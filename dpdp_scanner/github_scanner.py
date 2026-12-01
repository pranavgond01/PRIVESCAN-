"""Secure GitHub repository URL parser and shallow cloner for DPDP scanning."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]*$")


class GitHubScanError(RuntimeError):
    """Raised when a GitHub repository URL is invalid or cannot be cloned."""


def is_github_url(target: str) -> bool:
    """Return True if target looks like a GitHub repository URL."""
    s = target.strip().lower()
    return s.startswith("https://github.com/") or s.startswith("http://github.com/") or s.startswith("github.com/")


def parse_github_url(raw_url: str) -> tuple[str, str, str | None]:
    """Validate and normalize a GitHub URL into (display_url, clone_url, branch)."""
    s = raw_url.strip()
    if s.lower().startswith("github.com/"):
        s = "https://" + s
    elif s.lower().startswith("http://github.com/"):
        s = "https://" + s[len("http://"):]

    parsed = urlparse(s)
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise GitHubScanError("Only public https://github.com/<owner>/<repo> URLs are supported.")
    if parsed.params or parsed.query or parsed.fragment:
        raise GitHubScanError("Invalid GitHub repository URL: unexpected parameters or query string.")

    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        raise GitHubScanError("Invalid GitHub URL. Expected https://github.com/<owner>/<repo>.")

    owner = parts[0]
    repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]

    if not _OWNER_REPO_RE.fullmatch(owner) or not _OWNER_REPO_RE.fullmatch(repo) or ".." in owner or ".." in repo:
        raise GitHubScanError("Invalid GitHub owner or repository name.")

    branch: str | None = None
    if len(parts) >= 4 and parts[2] == "tree":
        branch = "/".join(parts[3:])
        if not _BRANCH_RE.fullmatch(branch) or ".." in branch:
            raise GitHubScanError("Invalid branch name in GitHub URL.")

    display_url = f"https://github.com/{owner}/{repo}" + (f"/tree/{branch}" if branch else "")
    clone_url = f"https://github.com/{owner}/{repo}.git"
    return display_url, clone_url, branch


def _handle_remove_readonly(func, path, exc_info) -> None:
    """Ensure read-only .git pack files on Windows can be removed cleanly."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def remove_tree_safe(path: Path) -> None:
    """Recursively delete a directory, handling Windows read-only git files."""
    if path.exists():
        shutil.rmtree(path, onexc=_handle_remove_readonly)


def clone_github_repo(raw_url: str, dest_dir: Path, timeout_sec: int = 60) -> tuple[str, Path]:
    """Shallow-clone a public GitHub repository into dest_dir and return (display_url, repo_path)."""
    display_url, clone_url, branch = parse_github_url(raw_url)
    repo_dir = dest_dir / "repo"

    cmd = ["git", "clone", "--depth", "1", "--single-branch"]
    if branch:
        cmd.extend(["--branch", branch])
    cmd.extend(["--", clone_url, str(repo_dir)])

    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"

    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitHubScanError("Git executable not found on system PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitHubScanError(f"Cloning {display_url} timed out after {timeout_sec}s.") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "Unknown git error").strip()
        if "Repository not found" in err or "could not read Username" in err or "Authentication failed" in err:
            raise GitHubScanError(
                f"Could not access {display_url}. Make sure the repository exists and is public."
            )
        raise GitHubScanError(f"Failed to clone {display_url}: {err.splitlines()[-1]}")

    return display_url, repo_dir


def create_temp_clone_dir() -> Path:
    """Create a temporary workspace directory for cloning a GitHub repository."""
    return Path(tempfile.mkdtemp(prefix="dpdp_gh_"))
