"""DPDP Act 2023 Compliance Auditor: Consent Gaps, Retention Analysis, and Risk Scoring."""

from __future__ import annotations

from .code_scanner import CodeSignals
from .models import (
    ComplianceGap,
    DatabaseTableSummary,
    LeakFinding,
    PIIFinding,
    Severity,
)


def audit_consent_gaps(signals: CodeSignals, has_pii: bool) -> list[ComplianceGap]:
    """Evaluate DPDP Act Sections 5 & 6: Notice, Consent Collection, Ledger, and Withdrawal."""
    gaps: list[ComplianceGap] = []
    if not has_pii:
        return gaps

    # 1. Explicit consent collection
    if signals.consent_collection_hits:
        gaps.append(
            ComplianceGap(
                id="CONSENT-01",
                category="consent",
                check_name="Explicit Consent Collection Mechanism",
                status="PASS",
                severity=Severity.INFO,
                evidence=f"Found {len(signals.consent_collection_hits)} consent signal(s), e.g. {signals.consent_collection_hits[0]}",
                dpdp_section="Section 6(1) (Free, Specific, Informed, Unconditional Consent)",
                recommendation="Ensure consent checkboxes are unchecked by default and bundled separately per purpose.",
            )
        )
    else:
        gaps.append(
            ComplianceGap(
                id="CONSENT-01",
                category="consent",
                check_name="Explicit Consent Collection Mechanism",
                status="FAIL",
                severity=Severity.HIGH,
                evidence="No explicit user consent capture logic detected near data collection forms or APIs.",
                dpdp_section="Section 6(1) (Consent Requirements)",
                recommendation="Implement itemized, unbundled consent capture before collecting Aadhaar, PAN, phone, or email.",
            )
        )

    # 2. Consent audit trail / ledger
    if signals.consent_record_hits:
        gaps.append(
            ComplianceGap(
                id="CONSENT-02",
                category="consent",
                check_name="Consent Proof & Audit Ledger Storage",
                status="PASS",
                severity=Severity.INFO,
                evidence=f"Consent record tracking found: {signals.consent_record_hits[0]}",
                dpdp_section="Section 6(10) (Burden of Proof on Data Fiduciary)",
                recommendation="Retain immutable timestamp, notice version, and purpose ID for every consent artifact.",
            )
        )
    else:
        gaps.append(
            ComplianceGap(
                id="CONSENT-02",
                category="consent",
                check_name="Consent Proof & Audit Ledger Storage",
                status="FAIL",
                severity=Severity.CRITICAL,
                evidence="PII is processed without a verifiable consent ledger (consent_timestamp, purpose_id, notice_version).",
                dpdp_section="Section 6(10) (Data Fiduciary Must Prove Valid Consent)",
                recommendation="Create a consent_ledger table logging user_id, purpose, notice_version, status, and timestamp.",
            )
        )

    # 3. Consent withdrawal mechanism
    if signals.consent_withdraw_hits:
        gaps.append(
            ComplianceGap(
                id="CONSENT-03",
                category="consent",
                check_name="Consent Withdrawal Mechanism",
                status="PASS",
                severity=Severity.INFO,
                evidence=f"Consent withdrawal route/handler found: {signals.consent_withdraw_hits[0]}",
                dpdp_section="Section 6(4) (Right to Withdraw Consent Easily)",
                recommendation="Verify withdrawal immediately halts downstream analytics and third-party processor syncs.",
            )
        )
    else:
        gaps.append(
            ComplianceGap(
                id="CONSENT-03",
                category="consent",
                check_name="Consent Withdrawal Mechanism",
                status="FAIL",
                severity=Severity.HIGH,
                evidence="No consent withdrawal / revocation endpoint or opt-out workflow found in the codebase.",
                dpdp_section="Section 6(4)-(6) (Ease of Withdrawal Comparable to Giving Consent)",
                recommendation="Expose a self-service consent withdrawal endpoint & UI that stops non-essential processing.",
            )
        )

    # 4. Privacy notice & grievance officer
    if signals.privacy_notice_hits:
        gaps.append(
            ComplianceGap(
                id="CONSENT-04",
                category="notice",
                check_name="Privacy Notice & Grievance Contact",
                status="PASS",
                severity=Severity.INFO,
                evidence=f"Privacy notice reference found: {signals.privacy_notice_hits[0]}",
                dpdp_section="Section 5 (Itemized Notice Before or With Consent)",
                recommendation="Confirm notice is available in English + Eighth Schedule Indian languages where applicable.",
            )
        )
    else:
        gaps.append(
            ComplianceGap(
                id="CONSENT-04",
                category="notice",
                check_name="Privacy Notice & Grievance Contact",
                status="FAIL",
                severity=Severity.HIGH,
                evidence="No Privacy Notice / Data Protection Officer / Grievance Redressal reference detected.",
                dpdp_section="Section 5 & Section 8(10) (Notice & Grievance Officer)",
                recommendation="Publish an itemized Privacy Notice detailing data collected, purpose, retention, and Grievance Officer contact.",
            )
        )

    return gaps


def audit_retention_gaps(
    signals: CodeSignals,
    db_inventory: list[DatabaseTableSummary],
    orphan_deleted_notes: list[str],
) -> list[ComplianceGap]:
    """Evaluate DPDP Act Section 8(7): Storage Limitation, Erasure upon Withdrawal/Inactivity."""
    gaps: list[ComplianceGap] = []
    pii_tables = [t for t in db_inventory if t.pii_columns]

    # 1. Retention TTL / purge policy
    tables_without_ttl = [t.table_name for t in pii_tables if not t.has_retention_column]
    if signals.retention_policy_hits and not tables_without_ttl:
        gaps.append(
            ComplianceGap(
                id="RETENTION-01",
                category="retention",
                check_name="Defined Data Retention & Auto-Purge Policy",
                status="PASS",
                severity=Severity.INFO,
                evidence=f"Retention policy signals detected: {signals.retention_policy_hits[0]}",
                dpdp_section="Section 8(7) (Erase Data Once Purpose Is Served)",
                recommendation="Schedule automated audit checks verifying expired records are purged.",
            )
        )
    else:
        ev = (
            f"PII tables lacking retention/TTL columns: {', '.join(tables_without_ttl)}."
            if tables_without_ttl
            else "No data retention TTL, expiry timestamp, or scheduled purge job detected."
        )
        gaps.append(
            ComplianceGap(
                id="RETENTION-01",
                category="retention",
                check_name="Defined Data Retention & Auto-Purge Policy",
                status="FAIL",
                severity=Severity.HIGH,
                evidence=ev,
                dpdp_section="Section 8(7) (Storage Limitation & Mandatory Erasure)",
                recommendation="Add retention_until / expires_at metadata and a cron job to purge or anonymize stale PII.",
            )
        )

    # 2. Soft-delete / orphaned PII after account deletion
    if orphan_deleted_notes:
        gaps.append(
            ComplianceGap(
                id="RETENTION-02",
                category="erasure",
                check_name="Deleted Account PII Erasure Verification",
                status="FAIL",
                severity=Severity.CRITICAL,
                evidence=" | ".join(orphan_deleted_notes),
                dpdp_section="Section 8(7) & Section 12 (Right to Erasure)",
                recommendation="Hard-delete or cryptographically anonymize PII columns when a user deletes their account.",
            )
        )
    elif signals.soft_delete_hits and not signals.hard_delete_hits:
        gaps.append(
            ComplianceGap(
                id="RETENTION-02",
                category="erasure",
                check_name="Deleted Account PII Erasure Verification",
                status="WARN",
                severity=Severity.MEDIUM,
                evidence=f"Soft-delete pattern detected ({signals.soft_delete_hits[0]}) without corresponding PII anonymization.",
                dpdp_section="Section 12 (Right to Correction and Erasure)",
                recommendation="Ensure soft-deleted records strip Aadhaar, PAN, phone, email, and address within SLA.",
            )
        )
    else:
        gaps.append(
            ComplianceGap(
                id="RETENTION-02",
                category="erasure",
                check_name="Deleted Account PII Erasure Verification",
                status="PASS" if signals.hard_delete_hits else "WARN",
                severity=Severity.INFO if signals.hard_delete_hits else Severity.MEDIUM,
                evidence=(
                    f"Erasure/anonymization routine found: {signals.hard_delete_hits[0]}"
                    if signals.hard_delete_hits
                    else "No explicit user erasure workflow found in code."
                ),
                dpdp_section="Section 12 (Right to Erasure)",
                recommendation="Provide an automated user data erasure API cascading to DBs, caches, and backups.",
            )
        )

    # 3. Unmasked sensitive IDs at rest
    unmasked_tables = [t for t in pii_tables if t.unmasked_pii_rows > 0]
    if unmasked_tables:
        desc = ", ".join(f"{t.table_name} ({t.unmasked_pii_rows} sampled rows)" for t in unmasked_tables)
        gaps.append(
            ComplianceGap(
                id="RETENTION-03",
                category="security",
                check_name="Encryption / Masking of Sensitive IDs at Rest",
                status="FAIL",
                severity=Severity.CRITICAL,
                evidence=f"Raw unmasked Aadhaar/PAN/Card numbers stored in database: {desc}.",
                dpdp_section="Section 8(5) (Reasonable Security Safeguards Against Breach)",
                recommendation="Encrypt Aadhaar/PAN with KMS/AES-GCM or store UIDAI-compliant masked tokens/vault references.",
            )
        )

    # 4. Backup / archive retention risk
    if signals.backup_retention_risks:
        gaps.append(
            ComplianceGap(
                id="RETENTION-04",
                category="retention",
                check_name="Backup & Archive Retention Hygiene",
                status="FAIL",
                severity=Severity.MEDIUM,
                evidence=f"Indefinite backup/archive retention pattern: {signals.backup_retention_risks[0]}",
                dpdp_section="Section 8(7) (Retention Limitation)",
                recommendation="Apply rolling retention windows to DB backups and re-apply erasure tombstones after restore.",
            )
        )

    return gaps


def compute_score_and_actions(
    pii_findings: list[PIIFinding],
    leak_findings: list[LeakFinding],
    consent_gaps: list[ComplianceGap],
    retention_gaps: list[ComplianceGap],
) -> tuple[int, str, list[dict[str, str]]]:
    """Calculate overall DPDP readiness score (0-100) and prioritized remediation actions."""
    score = 100
    for leak in leak_findings:
        if leak.severity == Severity.CRITICAL:
            score -= 12
        elif leak.severity == Severity.HIGH:
            score -= 7
        else:
            score -= 3

    for gap in consent_gaps + retention_gaps:
        if gap.status == "FAIL":
            if gap.severity == Severity.CRITICAL:
                score -= 15
            elif gap.severity == Severity.HIGH:
                score -= 10
            else:
                score -= 5
        elif gap.status == "WARN":
            score -= 3

    unmasked_critical_pii = sum(
        1 for f in pii_findings
        if not f.is_masked and f.source_kind == "database" and f.severity == Severity.CRITICAL
    )
    score -= min(unmasked_critical_pii * 3, 15)

    score = max(0, min(100, score))
    if score < 40:
        risk = "CRITICAL"
    elif score < 65:
        risk = "HIGH"
    elif score < 85:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    actions: list[dict[str, str]] = []
    if any(l.leak_kind in ("code_log_sink", "log_file_exposure") for l in leak_findings):
        actions.append(
            {
                "priority": "P0",
                "title": "Stop logging Aadhaar, PAN, and mobile numbers",
                "detail": "Add a structured log masking filter and remove print/logger calls containing PII variables.",
                "dpdp_section": "Section 8(5)",
            }
        )
    for gap in consent_gaps + retention_gaps:
        if gap.status == "FAIL":
            actions.append(
                {
                    "priority": "P0" if gap.severity == Severity.CRITICAL else "P1",
                    "title": gap.check_name,
                    "detail": gap.recommendation,
                    "dpdp_section": gap.dpdp_section,
                }
            )
    if any(l.leak_kind == "third_party_egress" for l in leak_findings):
        actions.append(
            {
                "priority": "P1",
                "title": "Audit third-party analytics & webhook PII sharing",
                "detail": "Strip raw PII before sending events to Mixpanel/Segment/analytics and sign DPAs with processors.",
                "dpdp_section": "Section 6 & 8(2)",
            }
        )
    if any(l.leak_kind == "hardcoded_pii" for l in leak_findings):
        actions.append(
            {
                "priority": "P1",
                "title": "Purge hardcoded real PII from source/config files",
                "detail": "Replace real Aadhaar/PAN/mobile fixtures with synthetic test data and rotate exposed credentials.",
                "dpdp_section": "Section 8(5)",
            }
        )

    return score, risk, actions
