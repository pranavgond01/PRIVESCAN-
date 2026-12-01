"""Structured data models for DPDP compliance scan findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class PIIType(str, Enum):
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    ADDRESS = "ADDRESS"
    NAME = "NAME"
    UPI_ID = "UPI_ID"
    BANK_CARD = "BANK_CARD"
    IFSC = "IFSC"
    GSTIN = "GSTIN"
    PASSPORT = "PASSPORT"


@dataclass
class PIIFinding:
    id: str
    pii_type: PIIType
    source_kind: str  # "code" | "database" | "log" | "form"
    location: str     # file:line or table.column or log:line
    matched_preview: str  # always masked/redacted for safe reporting
    confidence: float
    validated: bool
    validation_method: str
    severity: Severity
    is_masked: bool = False
    context: str = ""
    dpdp_section: str = "Section 4 & 8 (Personal Data Processing & Security)"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["pii_type"] = self.pii_type.value
        d["severity"] = self.severity.value
        return d


@dataclass
class LeakFinding:
    id: str
    leak_kind: str    # "code_log_sink" | "log_file_exposure" | "hardcoded_pii" | "third_party_egress"
    location: str
    sink: str         # e.g., "print", "logger.info", "console.log", "analytics.track"
    pii_types: list[str]
    snippet: str
    severity: Severity
    remediation: str
    dpdp_section: str = "Section 8(5) (Reasonable Security Safeguards)"
    file_path: str = ""
    line_number: int | None = None
    fix_example: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class DataFlowNode:
    id: str
    label: str
    layer: str        # "collection" | "api" | "storage" | "external" | "logs"
    location: str
    pii_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DataFlowEdge:
    source: str
    target: str
    label: str
    pii_fields: list[str] = field(default_factory=list)
    risk_flag: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DataFlowMap:
    nodes: list[DataFlowNode] = field(default_factory=list)
    edges: list[DataFlowEdge] = field(default_factory=list)
    paths: list[list[str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "paths": self.paths,
        }


@dataclass
class ComplianceGap:
    id: str
    category: str     # "consent" | "retention" | "security" | "notice" | "erasure"
    check_name: str
    status: str       # "PASS" | "WARN" | "FAIL"
    severity: Severity
    evidence: str
    dpdp_section: str
    recommendation: str
    fix_example: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class DatabaseTableSummary:
    db_path: str
    table_name: str
    row_count: int
    pii_columns: dict[str, list[str]]  # column -> detected PII types
    has_retention_column: bool
    has_deleted_flag: bool
    unmasked_pii_rows: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    target_path: str
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    files_scanned: int = 0
    databases_scanned: int = 0
    logs_scanned: int = 0
    compliance_score: int = 100
    risk_level: str = "LOW"
    pii_findings: list[PIIFinding] = field(default_factory=list)
    leak_findings: list[LeakFinding] = field(default_factory=list)
    data_flow: DataFlowMap = field(default_factory=DataFlowMap)
    consent_gaps: list[ComplianceGap] = field(default_factory=list)
    retention_gaps: list[ComplianceGap] = field(default_factory=list)
    db_inventory: list[DatabaseTableSummary] = field(default_factory=list)
    recommended_actions: list[dict[str, str]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        pii_counts: dict[str, int] = {}
        for f in self.pii_findings:
            pii_counts[f.pii_type.value] = pii_counts.get(f.pii_type.value, 0) + 1

        consent_fails = sum(1 for g in self.consent_gaps if g.status == "FAIL")
        retention_fails = sum(1 for g in self.retention_gaps if g.status == "FAIL")
        return {
            "target_path": self.target_path,
            "scanned_at": self.scanned_at,
            "compliance_score": self.compliance_score,
            "risk_level": self.risk_level,
            "files_scanned": self.files_scanned,
            "databases_scanned": self.databases_scanned,
            "logs_scanned": self.logs_scanned,
            "total_pii_findings": len(self.pii_findings),
            "pii_breakdown": pii_counts,
            "total_leak_findings": len(self.leak_findings),
            "consent_gaps_failed": consent_fails,
            "retention_gaps_failed": retention_fails,
            "data_flow_nodes": len(self.data_flow.nodes),
            "data_flow_edges": len(self.data_flow.edges),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "pii_findings": [f.to_dict() for f in self.pii_findings],
            "leak_findings": [f.to_dict() for f in self.leak_findings],
            "data_flow": self.data_flow.to_dict(),
            "consent_gaps": [g.to_dict() for g in self.consent_gaps],
            "retention_gaps": [g.to_dict() for g in self.retention_gaps],
            "db_inventory": [d.to_dict() for d in self.db_inventory],
            "recommended_actions": self.recommended_actions,
        }
