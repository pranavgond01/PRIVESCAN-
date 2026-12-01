"""Tests for GitHub repository URL parsing, cloning, cleanup, and API scanning."""

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dpdp_scanner import github_scanner, orchestrator
from dpdp_scanner.github_scanner import (
    GitHubScanError,
    is_github_url,
    parse_github_url,
    remove_tree_safe,
)
from dpdp_scanner.server import app


def test_parse_github_url_valid_and_invalid():
    assert is_github_url("https://github.com/octocat/Hello-World")
    assert is_github_url("github.com/octocat/Hello-World")
    assert not is_github_url("C:\\projects\\myapp")

    assert parse_github_url("https://github.com/acme-in/pay-api") == (
        "https://github.com/acme-in/pay-api",
        "https://github.com/acme-in/pay-api.git",
        None,
    )
    assert parse_github_url("github.com/acme-in/pay-api.git") == (
        "https://github.com/acme-in/pay-api",
        "https://github.com/acme-in/pay-api.git",
        None,
    )
    assert parse_github_url("https://github.com/acme-in/pay-api/tree/release/v1") == (
        "https://github.com/acme-in/pay-api/tree/release/v1",
        "https://github.com/acme-in/pay-api.git",
        "release/v1",
    )

    for bad in (
        "https://evil.com/acme/repo",
        "https://github.com/only-owner",
        "https://github.com/../etc/passwd",
        "https://github.com/acme/repo;rm -rf",
        "https://github.com/acme/repo/tree/-badbranch",
    ):
        with pytest.raises(GitHubScanError):
            parse_github_url(bad)


def test_git_clone_scan_and_windows_cleanup(tmp_path: Path, monkeypatch):
    # Create a real local git repository with a deliberate PII log leak
    src_repo = tmp_path / "remote_repo"
    src_repo.mkdir()
    (src_repo / "app.py").write_text(
        'def kyc(aadhaar_number):\n    print("Aadhaar:", aadhaar_number)\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=src_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.in"], cwd=src_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=src_repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=src_repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=src_repo, check=True, capture_output=True)

    clone_workspace = tmp_path / "clone_dest"
    clone_workspace.mkdir()

    def _fake_clone(raw_url: str, dest_dir: Path, timeout_sec: int = 60):
        display_url, _, _ = parse_github_url(raw_url)
        target = dest_dir / "repo"
        subprocess.run(
            ["git", "clone", "--depth", "1", str(src_repo), str(target)],
            check=True,
            capture_output=True,
        )
        return display_url, target

    monkeypatch.setattr(orchestrator, "clone_github_repo", _fake_clone)

    report = orchestrator.scan_target("https://github.com/acme-in/fintech-kyc")
    assert report.target_path == "https://github.com/acme-in/fintech-kyc"
    assert any("AADHAAR" in lk.pii_types for lk in report.leak_findings)

    # Also verify Windows read-only .git cleanup works directly
    cloned_tmp = github_scanner.create_temp_clone_dir()
    subprocess.run(
        ["git", "clone", str(src_repo), str(cloned_tmp / "repo")],
        check=True,
        capture_output=True,
    )
    remove_tree_safe(cloned_tmp)
    assert not cloned_tmp.exists()


def test_api_github_validation_and_scan(tmp_path: Path, monkeypatch):
    client = TestClient(app)

    bad_res = client.post("/api/scan", json={"target_path": "https://github.com/only-owner"})
    assert bad_res.status_code == 400
    assert "Invalid GitHub URL" in bad_res.json()["detail"]

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "api.py").write_text('def save(pan_number):\n    print(pan_number)\n', encoding="utf-8")

    monkeypatch.setattr(
        orchestrator,
        "clone_github_repo",
        lambda raw_url, dest_dir, timeout_sec=60: ("https://github.com/acme-in/demo", repo_dir),
    )
    monkeypatch.setattr(orchestrator, "remove_tree_safe", lambda p: None)

    ok_res = client.post("/api/scan", json={"target_path": "https://github.com/acme-in/demo"})
    assert ok_res.status_code == 200
    data = ok_res.json()
    assert data["summary"]["target_path"] == "https://github.com/acme-in/demo"
    assert data["summary"]["total_leak_findings"] >= 1

    # Export PDF using the cached GitHub scan target_path
    pdf_res = client.get("/api/report/pdf", params={"target_path": "https://github.com/acme-in/demo"})
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF-")
