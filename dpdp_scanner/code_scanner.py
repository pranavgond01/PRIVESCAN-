"""Source code, form, and config scanner with Python AST taint tracking."""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import LeakFinding, PIIFinding, PIIType, Severity
from .pii_detector import classify_field_name, detect_pii_in_text, severity_for

SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    "dist", "build", ".next", ".mypy_cache",
}

SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "pipfile.lock", "composer.lock", "cargo.lock",
}

SKIP_FILE_SUFFIXES = (
    ".min.js", ".min.css", ".map", "-weights_manifest.json",
)

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".sql", ".json", ".yaml", ".yml", ".env"}

_LOG_SINK_NAMES = {
    "print", "pprint", "console.log", "console.info", "console.warn", "console.error",
    "console.debug", "logger.info", "logger.debug", "logger.warning", "logger.warn",
    "logger.error", "logger.critical", "logging.info", "logging.debug", "logging.warning",
    "logging.error", "log.info", "log.debug", "log.error",
}

_EXTERNAL_SINK_HINTS = (
    "analytics", "mixpanel", "segment", "amplitude", "gtag", "fbq",
    "sentry", "posthog", "clevertap", "moengage", "webengage",
    "requests.post", "httpx.post", "axios.post", "fetch(", "webhook",
)

_DB_SINK_HINTS = (
    "execute", "executemany", "insert", "insert_one", "insert_many",
    "session.add", "db.add", "save(", "create(", "prisma.", "mongoose",
)


@dataclass
class CodeSignals:
    """Compliance and data-flow metadata discovered during source scanning."""

    endpoints: list[dict] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    db_writes: list[dict] = field(default_factory=list)
    external_sends: list[dict] = field(default_factory=list)
    log_sinks: list[dict] = field(default_factory=list)
    consent_collection_hits: list[str] = field(default_factory=list)
    consent_record_hits: list[str] = field(default_factory=list)
    consent_withdraw_hits: list[str] = field(default_factory=list)
    privacy_notice_hits: list[str] = field(default_factory=list)
    retention_policy_hits: list[str] = field(default_factory=list)
    hard_delete_hits: list[str] = field(default_factory=list)
    soft_delete_hits: list[str] = field(default_factory=list)
    backup_retention_risks: list[str] = field(default_factory=list)


def _call_name(node: ast.Call) -> str:
    func = node.func
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def _expr_pii_types(
    node: ast.AST,
    tainted: dict[str, set[PIIType]],
) -> set[PIIType]:
    """Collect all PII types referenced anywhere inside an AST expression."""
    found: set[PIIType] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            if sub.id in tainted:
                found.update(tainted[sub.id])
            found.update(classify_field_name(sub.id))
        elif isinstance(sub, ast.Attribute):
            found.update(classify_field_name(sub.attr))
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            for hit in detect_pii_in_text(sub.value):
                found.add(hit.pii_type)
            # Also check if a string key like payload["aadhaar"] is used
            if len(sub.value) <= 40 and re.fullmatch(r"[A-Za-z0-9_.\-]+", sub.value):
                found.update(classify_field_name(sub.value))
    return found


def _build_code_fix_example(
    leak_kind: str,
    rel_path: str,
    lineno: int,
    snippet: str,
    sink: str,
    pii_vars: list[str],
    is_js: bool = False,
) -> str:
    """Generate a concrete, line-specific before/after fix tip for a detected leak."""
    if leak_kind == "code_log_sink":
        if is_js:
            fixed = snippet
            for var in pii_vars:
                fixed = re.sub(rf"\b{re.escape(var)}\b", "'[REDACTED]'", fixed)
            if fixed == snippet:
                fixed = f"// Remove {sink}() or mask sensitive fields before logging"
            return f"On {rel_path} line {lineno}: remove {sink}() in production or redact PII:\n{fixed}"
        fixed = snippet
        for var in pii_vars:
            fixed = re.sub(rf"\b{re.escape(var)}\b", f"mask_pii({var})", fixed)
        if fixed == snippet:
            fixed = f"# Remove {sink}() call or pass only non-PII user_id"
        return (
            f"On {rel_path} line {lineno}: replace raw PII with masked/omitted values:\n"
            f"{fixed}\n"
            f"# Helper: mask_pii = lambda v: '*' * max(0, len(str(v)) - 4) + str(v)[-4:]"
        )
    if leak_kind == "third_party_egress":
        if is_js:
            return (
                f"On {rel_path} line {lineno}: gate with consent & drop raw PII before {sink}():\n"
                f"if (userConsent.analytics) {{ {sink}('event', {{ userId: hashedUserId }}); }}"
            )
        return (
            f"On {rel_path} line {lineno}: check consent & send hashed user_id instead of raw PII:\n"
            f"if has_consent(user_id, 'analytics'): {sink}('event', {{'user_id': hash_id(user_id)}})"
        )
    return f"On {rel_path} line {lineno}: replace literal PII with os.getenv(...) or synthetic test data."


def _route_from_decorator(dec: ast.AST) -> str | None:
    if isinstance(dec, ast.Call):
        cname = _call_name(dec).lower()
        if any(cname.endswith(f".{m}") for m in ("get", "post", "put", "patch", "delete", "route")):
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                method = cname.split(".")[-1].upper()
                return f"{method} {dec.args[0].value}"
    return None


class _PythonFileAnalyzer(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.pii_findings: list[PIIFinding] = []
        self.leak_findings: list[LeakFinding] = []
        self.signals = CodeSignals()
        self.current_route: str | None = None
        self.tainted: dict[str, set[PIIType]] = {}
        self._counter = 0

    def _next_id(self, prefix: str) -> str:
        self._counter += 1
        return f"{prefix}-{abs(hash(self.rel_path)) % 10000}-{self._counter}"

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()[:140]
        return ""

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev_tainted = dict(self.tainted)
        prev_route = self.current_route
        route = None
        for dec in node.decorator_list:
            route = _route_from_decorator(dec) or route

        fn_pii: set[PIIType] = set()
        for arg in node.args.args:
            types = classify_field_name(arg.arg)
            if types:
                self.tainted[arg.arg] = set(types)
                fn_pii.update(types)

        if route:
            self.current_route = f"{route} ({node.name})"
            self.signals.endpoints.append(
                {
                    "name": self.current_route,
                    "location": f"{self.rel_path}:{node.lineno}",
                    "pii_fields": sorted(p.value for p in fn_pii),
                }
            )
            low_route = route.lower()
            if "withdraw" in low_route or "revoke" in low_route or ("consent" in low_route and "delete" in low_route):
                self.signals.consent_withdraw_hits.append(f"{self.rel_path}:{node.lineno} -> {route}")
            if "privacy" in low_route or "notice" in low_route:
                self.signals.privacy_notice_hits.append(f"{self.rel_path}:{node.lineno} -> {route}")

        self.generic_visit(node)
        self.tainted = prev_tainted
        self.current_route = prev_route

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node: ast.Assign) -> None:
        rhs_pii = _expr_pii_types(node.value, self.tainted)
        for tgt in node.targets:
            if isinstance(tgt, ast.Name):
                name_pii = set(classify_field_name(tgt.id))
                combined = rhs_pii | name_pii
                if combined:
                    self.tainted[tgt.id] = combined
                for p in name_pii:
                    self.pii_findings.append(
                        PIIFinding(
                            id=self._next_id("PII"),
                            pii_type=p,
                            source_kind="code",
                            location=f"{self.rel_path}:{node.lineno}",
                            matched_preview=f"var:{tgt.id}",
                            confidence=0.82,
                            validated=False,
                            validation_method="ast_identifier_match",
                            severity=severity_for(p),
                            context=self._snippet(node.lineno),
                        )
                    )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name):
            name_pii = set(classify_field_name(node.target.id))
            rhs_pii = _expr_pii_types(node.value, self.tainted) if node.value else set()
            combined = name_pii | rhs_pii
            if combined:
                self.tainted[node.target.id] = combined
            for p in name_pii:
                self.pii_findings.append(
                    PIIFinding(
                        id=self._next_id("PII"),
                        pii_type=p,
                        source_kind="code",
                        location=f"{self.rel_path}:{node.lineno}",
                        matched_preview=f"field:{node.target.id}",
                        confidence=0.86,
                        validated=False,
                        validation_method="ast_schema_field",
                        severity=severity_for(p),
                        context=self._snippet(node.lineno),
                    )
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        cname = _call_name(node)
        cname_low = cname.lower()
        arg_pii: set[PIIType] = set()
        for a in node.args:
            arg_pii.update(_expr_pii_types(a, self.tainted))
        for kw in node.keywords:
            arg_pii.update(_expr_pii_types(kw.value, self.tainted))
            if kw.arg:
                arg_pii.update(classify_field_name(kw.arg))

        if arg_pii:
            pii_list = sorted(p.value for p in arg_pii)
            src_label = self.current_route or self.rel_path
            snip = self._snippet(node.lineno)
            pii_var_names = [
                sub.id for sub in ast.walk(node)
                if isinstance(sub, ast.Name) and (sub.id in self.tainted or classify_field_name(sub.id))
            ]
            # 1. Log leak sink
            if cname_low in _LOG_SINK_NAMES or cname_low.endswith((".info", ".debug", ".warning", ".error", ".critical")):
                sev = Severity.CRITICAL if any(p in ("AADHAAR", "PAN", "BANK_CARD") for p in pii_list) else Severity.HIGH
                self.leak_findings.append(
                    LeakFinding(
                        id=self._next_id("LEAK"),
                        leak_kind="code_log_sink",
                        location=f"{self.rel_path}:{node.lineno}",
                        sink=cname or "log",
                        pii_types=pii_list,
                        snippet=snip,
                        severity=sev,
                        remediation=f"Remove or mask {', '.join(pii_list)} before calling {cname}(). Never log raw Aadhaar/PAN/mobile.",
                        file_path=self.rel_path,
                        line_number=node.lineno,
                        fix_example=_build_code_fix_example(
                            "code_log_sink", self.rel_path, node.lineno, snip, cname or "log", pii_var_names, is_js=False
                        ),
                    )
                )
                self.signals.log_sinks.append(
                    {"source": src_label, "sink": cname, "location": f"{self.rel_path}:{node.lineno}", "pii_fields": pii_list}
                )
            # 2. Third-party / external egress
            elif any(h in cname_low for h in _EXTERNAL_SINK_HINTS):
                self.leak_findings.append(
                    LeakFinding(
                        id=self._next_id("LEAK"),
                        leak_kind="third_party_egress",
                        location=f"{self.rel_path}:{node.lineno}",
                        sink=cname,
                        pii_types=pii_list,
                        snippet=snip,
                        severity=Severity.HIGH,
                        remediation=f"Verify explicit user consent & Data Processor DPA before sending {', '.join(pii_list)} to {cname}.",
                        dpdp_section="Section 6 & 8(2) (Consent & Data Fiduciary/Processor)",
                        file_path=self.rel_path,
                        line_number=node.lineno,
                        fix_example=_build_code_fix_example(
                            "third_party_egress", self.rel_path, node.lineno, snip, cname, pii_var_names, is_js=False
                        ),
                    )
                )
                self.signals.external_sends.append(
                    {"source": src_label, "target": cname, "location": f"{self.rel_path}:{node.lineno}", "pii_fields": pii_list}
                )
            # 3. DB write sink
            elif any(h in cname_low for h in _DB_SINK_HINTS):
                self.signals.db_writes.append(
                    {"source": src_label, "target": cname, "location": f"{self.rel_path}:{node.lineno}", "pii_fields": pii_list}
                )

        self.generic_visit(node)


def _scan_compliance_keywords(text: str, rel_path: str, signals: CodeSignals) -> None:
    """Detect consent, privacy notice, and data retention patterns across code/HTML/SQL."""
    for idx, line in enumerate(text.splitlines(), start=1):
        low = line.lower()
        loc = f"{rel_path}:{idx}"
        if any(k in low for k in ("consent_given", "user_consent", "consentcheckbox", "i agree", "accept_terms", "dpdp_consent")):
            signals.consent_collection_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("consent_ledger", "consent_logs", "consent_history", "consent_timestamp", "consent_version", "purpose_id")):
            signals.consent_record_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("withdraw_consent", "revoke_consent", "opt_out", "consent/withdraw")):
            signals.consent_withdraw_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("privacy_notice", "privacy-policy", "privacy policy", "grievance_officer", "dpo@")):
            signals.privacy_notice_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("retention_days", "retain_until", "ttl", "expires_at", "purge_expired", "data_retention")):
            signals.retention_policy_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("delete from users", "hard_delete", "anonymize_user", "erase_pii", "purge_user")):
            signals.hard_delete_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("is_deleted", "deleted_at", "soft_delete", "status = 'deleted'", "status='deleted'")):
            signals.soft_delete_hits.append(f"{loc} -> {line.strip()[:80]}")
        if any(k in low for k in ("backup", "archive_users", "dump_")) and any(w in low for w in ("never delete", "forever", "indefinite", "no_expiry", "permanent")):
            signals.backup_retention_risks.append(f"{loc} -> {line.strip()[:80]}")


def _scan_non_python_file(
    path: Path,
    rel_path: str,
    text: str,
    pii_findings: list[PIIFinding],
    leak_findings: list[LeakFinding],
    signals: CodeSignals,
) -> None:
    ext = path.suffix.lower()
    lines = text.splitlines()

    # HTML / JSX forms
    if ext in (".html", ".jsx", ".tsx"):
        form_inputs = re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', text, flags=re.IGNORECASE)
        form_pii: list[str] = []
        for fname in form_inputs:
            for pt in classify_field_name(fname):
                if pt.value not in form_pii:
                    form_pii.append(pt.value)
        if form_pii:
            signals.forms.append(
                {
                    "name": f"Form ({rel_path})",
                    "location": rel_path,
                    "pii_fields": form_pii,
                }
            )

    # JS/TS logging & external analytics sinks
    if ext in (".js", ".ts", ".jsx", ".tsx"):
        for idx, line in enumerate(lines, start=1):
            m_log = re.search(r"(console\.\w+|logger\.\w+)\s*\((.+)\)", line)
            if m_log:
                sink = m_log.group(1)
                args_str = m_log.group(2)
                pii_types = {p.value for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", args_str) for p in classify_field_name(tok)}
                for det in detect_pii_in_text(args_str):
                    pii_types.add(det.pii_type.value)
                if pii_types:
                    plist = sorted(pii_types)
                    js_vars = [tok for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", args_str) if classify_field_name(tok)]
                    snip = line.strip()[:140]
                    leak_findings.append(
                        LeakFinding(
                            id=f"LEAK-JS-{abs(hash(rel_path)) % 10000}-{idx}",
                            leak_kind="code_log_sink",
                            location=f"{rel_path}:{idx}",
                            sink=sink,
                            pii_types=plist,
                            snippet=snip,
                            severity=Severity.CRITICAL if any(p in ("AADHAAR", "PAN", "BANK_CARD") for p in plist) else Severity.HIGH,
                            remediation=f"Redact {', '.join(plist)} before logging via {sink}().",
                            file_path=rel_path,
                            line_number=idx,
                            fix_example=_build_code_fix_example(
                                "code_log_sink", rel_path, idx, snip, sink, js_vars, is_js=True
                            ),
                        )
                    )
                    signals.log_sinks.append(
                        {"source": rel_path, "sink": sink, "location": f"{rel_path}:{idx}", "pii_fields": plist}
                    )

            for hint in ("analytics.track", "mixpanel.track", "segment.track", "fetch(", "axios.post"):
                if hint in line:
                    pii_types = {p.value for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", line) for p in classify_field_name(tok)}
                    if pii_types:
                        plist = sorted(pii_types)
                        js_vars = [tok for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", line) if classify_field_name(tok)]
                        snip = line.strip()[:140]
                        sink_name = hint.rstrip("(")
                        leak_findings.append(
                            LeakFinding(
                                id=f"LEAK-EXT-{abs(hash(rel_path)) % 10000}-{idx}",
                                leak_kind="third_party_egress",
                                location=f"{rel_path}:{idx}",
                                sink=sink_name,
                                pii_types=plist,
                                snippet=snip,
                                severity=Severity.HIGH,
                                remediation=f"Ensure consent & masking before sending {', '.join(plist)} to {sink_name}.",
                                file_path=rel_path,
                                line_number=idx,
                                fix_example=_build_code_fix_example(
                                    "third_party_egress", rel_path, idx, snip, sink_name, js_vars, is_js=True
                                ),
                            )
                        )
                        signals.external_sends.append(
                            {"source": rel_path, "target": hint.rstrip("("), "location": f"{rel_path}:{idx}", "pii_fields": plist}
                        )

    # Hardcoded real PII values in any text/config/code file
    for idx, line in enumerate(lines, start=1):
        hits = detect_pii_in_text(line)
        for h in hits:
            if h.is_masked:
                continue
            loc = f"{rel_path}:{idx}"
            pii_findings.append(
                PIIFinding(
                    id=f"PII-VAL-{abs(hash(loc)) % 10000}-{idx}",
                    pii_type=h.pii_type,
                    source_kind="code",
                    location=loc,
                    matched_preview=h.masked_preview,
                    confidence=h.confidence,
                    validated=h.validated,
                    validation_method=h.validation_method,
                    severity=h.severity,
                    is_masked=h.is_masked,
                    context=line.strip()[:120],
                )
            )
            if h.pii_type in (PIIType.AADHAAR, PIIType.PAN, PIIType.BANK_CARD, PIIType.PHONE):
                leak_findings.append(
                    LeakFinding(
                        id=f"LEAK-HC-{abs(hash(loc)) % 10000}-{idx}",
                        leak_kind="hardcoded_pii",
                        location=loc,
                        sink="source_literal",
                        pii_types=[h.pii_type.value],
                        snippet=f"[REDACTED {h.pii_type.value}: {h.masked_preview}]",
                        severity=Severity.HIGH,
                        remediation="Remove real/hardcoded PII from source code or config files; use synthetic test fixtures.",
                        file_path=rel_path,
                        line_number=idx,
                        fix_example=_build_code_fix_example(
                            "hardcoded_pii", rel_path, idx, "", "source_literal", []
                        ),
                    )
                )


def scan_codebase(root_dir: Path) -> tuple[int, list[PIIFinding], list[LeakFinding], CodeSignals]:
    """Scan all source, form, SQL, and config files under root_dir."""
    files_scanned = 0
    pii_findings: list[PIIFinding] = []
    leak_findings: list[LeakFinding] = []
    agg_signals = CodeSignals()

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            fname_low = fname.lower()
            if fname_low in SKIP_FILES or fname_low.endswith(SKIP_FILE_SUFFIXES):
                continue
            if fpath.suffix.lower() not in CODE_EXTENSIONS and not fname.startswith(".env"):
                continue
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            rel_path = str(fpath.relative_to(root_dir)).replace("\\", "/")
            _scan_compliance_keywords(text, rel_path, agg_signals)

            if fpath.suffix.lower() == ".py":
                lines = text.splitlines()
                try:
                    tree = ast.parse(text, filename=rel_path)
                    analyzer = _PythonFileAnalyzer(rel_path, lines)
                    analyzer.visit(tree)
                    pii_findings.extend(analyzer.pii_findings)
                    leak_findings.extend(analyzer.leak_findings)
                    sig = analyzer.signals
                    agg_signals.endpoints.extend(sig.endpoints)
                    agg_signals.db_writes.extend(sig.db_writes)
                    agg_signals.external_sends.extend(sig.external_sends)
                    agg_signals.log_sinks.extend(sig.log_sinks)
                    agg_signals.consent_withdraw_hits.extend(sig.consent_withdraw_hits)
                    agg_signals.privacy_notice_hits.extend(sig.privacy_notice_hits)
                except SyntaxError:
                    pass
                # Also check string literals inside .py for hardcoded real PII
                for idx, line in enumerate(lines, start=1):
                    for h in detect_pii_in_text(line):
                        if h.is_masked:
                            continue
                        loc = f"{rel_path}:{idx}"
                        pii_findings.append(
                            PIIFinding(
                                id=f"PII-LIT-{abs(hash(loc)) % 10000}-{idx}",
                                pii_type=h.pii_type,
                                source_kind="code",
                                location=loc,
                                matched_preview=h.masked_preview,
                                confidence=h.confidence,
                                validated=h.validated,
                                validation_method=h.validation_method,
                                severity=h.severity,
                                context=line.strip()[:120],
                            )
                        )
            else:
                _scan_non_python_file(fpath, rel_path, text, pii_findings, leak_findings, agg_signals)

    return files_scanned, pii_findings, leak_findings, agg_signals
