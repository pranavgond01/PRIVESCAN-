# PRIVESCAN | Intelligent Data Privacy & PII Scanner 🇮🇳

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![DPDP Act 2023](https://img.shields.io/badge/Compliance-DPDP%20Act%202023-FF9933)](https://www.meity.gov.in/)
[![Tests](https://img.shields.io/badge/Pytest-14%20Passing-16A34A)](./tests)

An automated **Data Privacy & Compliance Scanner** built specifically for India's **Digital Personal Data Protection (DPDP) Act, 2023**.

Point it at a **local codebase** or paste a **public GitHub repository URL** — it scans source code, SQLite databases, and application logs to map where personal data lives, catch leaks with line-level fix suggestions, trace end-to-end data flows, audit consent & retention gaps, and export executive **PDF** and **JSON** audit reports.

---

## Why This Exists

Most Indian startups, fintechs, edtechs, and healthtech teams collect sensitive personal data (Aadhaar, PAN, mobile numbers, UPI IDs, emails) without full visibility into:
1. **Where** that PII is stored across codebases, database tables, and log files.
2. **Whether** raw Aadhaar/PAN/mobile numbers are leaking into `print()`, `logger.info()`, `console.log()`, or third-party analytics SDKs.
3. **Whether** deleted accounts (`is_deleted = 1`) still silently retain user PII or lack consent audit trails required under the DPDP Act, 2023.

---

## Architecture

```
  [ Local Folder / SQLite DBs / .log Files ]  OR  [ Public GitHub Repo URL ]
                                    │
                                    ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 1. PII & Validator Engine                                           │
  │    Verhoeff (Aadhaar), PAN Entity Code, GSTIN Mod-36, Luhn+IIN, UPI │
  ├─────────────────────────────────────────────────────────────────────┤
  │ 2. Multi-Source Scanners                                            │
  │    Python AST Taint Tracker • JS/TS/HTML Scanner • SQLite & Logs    │
  ├─────────────────────────────────────────────────────────────────────┤
  │ 3. Data Flow Mapper & DPDP Auditor                                  │
  │    Form → API → DB → 3rd-Party → Logs • Consent & Retention Checks  │
  └─────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
         [ Interactive Web Dashboard ]  +  [ PDF & JSON Audit Reports ]
```

---

## Key Features

### 1. India-Specific PII Detection & Cryptographic Validation
| PII Type | Validation / Heuristic | False-Positive Guards |
| :--- | :--- | :--- |
| **Aadhaar Number** | 12-digit + **Verhoeff checksum** + masked pattern (`XXXX-XXXX-1234`) | Leading `0`/`1` rejected, repeated digits rejected, decimal boundaries guarded |
| **PAN Card** | 10-char `[A-Z]{5}[0-9]{4}[A-Z]` + 4th-char entity code (`P`, `C`, `H`, `A`, `B`, `G`, `J`, `L`, `F`, `T`) | Context confidence boosting (`pan`, `kyc`, `tax`) |
| **Indian Mobile** | `+91` / `0` / 10-digit starting `6–9` | Rejects low-entropy numbers & Aadhaar substrings |
| **UPI ID (VPA)** | Validated against Indian PSP handles (`@okaxis`, `@ybl`, `@oksbi`, `@paytm`, etc.) | Deduplicated against standard emails |
| **GSTIN & IFSC** | 15-char GSTIN **mod-36 checksum** + embedded PAN; IFSC `[A-Z]{4}0[A-Z0-9]{6}` | Validated bank/state prefixes |
| **Payment Cards** | **Luhn mod-10** + Network IIN/BIN prefix (**Visa, Mastercard, Amex, RuPay, Discover**) | Decimal float-boundary guards + skips ML weight manifests (`*-weights_manifest.json`) & lockfiles |
| **Email, Passport & Address** | RFC email pattern, passport context check, Indian 6-digit PIN + locality heuristics | Context-gated to minimize noise |

### 2. Sensitive Data Leak Detection + Line-Level Fix Tips
* **Python AST Taint Tracking:** Traces PII from route inputs, variables, and dictionary subscripts (`payload["aadhaar_number"]`) into logging sinks (`print`, `logger.*`, `logging.*`) and third-party analytics/HTTP sinks (`analytics.track`, `mixpanel.track`, `requests.post`).
* **JS/TS & Log File Scanning:** Flags `console.log()` / `mixpanel.track()` PII leaks, hardcoded PII literals, and unmasked PII inside `.log` / `.jsonl` files.
* **Actionable Before/After Tips:** Every leak reports the exact **file path**, **line number**, **offending snippet**, and a **copy-pasteable fix** (e.g., `mask_pii()` redaction or consent gating).

### 3. End-to-End Data Flow Mapping
Automatically constructs a 5-layer lineage graph:
`Collection Forms (HTML/JSX)` → `Backend APIs` → `Databases (SQLite)` → `3rd-Party Services` → `Log Sinks & Files`

### 4. Consent Gap Detection (DPDP Sections 5 & 6)
Audits the codebase for:
* Explicit consent collection mechanism
* Verifiable consent audit ledger (`consent_timestamp`, `purpose_id`, `notice_version`)
* Self-service consent withdrawal / revocation routes
* Privacy Notice & Grievance Officer contact availability

### 5. Data Retention & Erasure Analysis (DPDP Sections 8(7) & 12)
* Inspects SQLite table schemas & sample rows for missing retention/TTL columns (`expires_at`, `retain_until`, `ttl`).
* Flags unmasked Aadhaar/PAN/Card values stored at rest.
* Detects **soft-deleted accounts** (`is_deleted = 1` or `deleted_at IS NOT NULL`) that still retain user PII.

### 6. Interactive Dashboard, Direct GitHub Scan & Report Exports
* **Direct GitHub Repo Scanning:** Paste any public `https://github.com/<owner>/<repo>` URL (including `/tree/<branch>`) — shallow-clones (`--depth 1`), scans, and cleans up safely.
* **Clickable KPI Inspector Cards:** Click any KPI card (`Readiness Score`, `PII Entities`, `Sensitive Data Leaks`, `Consent Gaps`, `Retention Gaps`) to drill straight into exact files, line numbers, code snippets, and fix tips.
* **PDF & JSON Audit Exports:** One-click executive PDF generation via ReportLab and structured JSON export.

---

## Project Structure

```text
dpdp-scanner/
├── dpdp_scanner/
│   ├── validators.py         # Verhoeff (Aadhaar), PAN, GSTIN mod-36, Luhn, UPI, IFSC, Phone
│   ├── pii_detector.py       # Unified regex + checksum + field-name classifier + masking
│   ├── code_scanner.py       # Python AST taint tracker + JS/TS/HTML scanner + fix tips
│   ├── db_log_scanner.py     # SQLite schema/row inspector + .log/.jsonl leak scanner
│   ├── flow_mapper.py        # 5-layer Data Flow Graph & lineage path builder
│   ├── dpdp_auditor.py       # Consent & retention gap checks + DPDP readiness scoring
│   ├── github_scanner.py     # Safe GitHub URL validation, shallow clone & cleanup
│   ├── orchestrator.py       # Unified scan_target() / run_full_scan() pipeline
│   ├── report_generator.py   # JSON + executive ReportLab PDF audit report generator
│   ├── cli.py                # CLI entrypoint (`dpdp-scan`)
│   ├── server.py             # FastAPI backend & export endpoints
│   └── static/
│       └── index.html        # Tailwind CSS + interactive KPI inspector dashboard
├── sample_startup_repo/      # Synthetic Indian fintech app with intentional DPDP gaps
├── tests/                    # 14 unit & integration tests (pytest)
└── pyproject.toml
```

---

## Quick Start

### 1. Setup
```bash
git clone https://github.com/pranavgond01/DPDP-Act-2023-Compliance-PII-Scanner.git
cd DPDP-Act-2023-Compliance-PII-Scanner

python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# Linux / macOS:
# source .venv/bin/activate

pip install fastapi uvicorn reportlab pytest httpx python-multipart
```

### 2. Run the Web Dashboard
```bash
uvicorn dpdp_scanner.server:app --host 127.0.0.1 --port 8000
```
Open **`http://127.0.0.1:8000`** in your browser:
* Paste a **local folder path** or a **public GitHub repository URL** and click **Scan Target**, or
* Click **Scan Demo Startup** to test against the built-in `sample_startup_repo`.

### 3. Run via CLI
```bash
# Scan the built-in demo startup repo and export PDF + JSON reports
python -m dpdp_scanner.cli ./sample_startup_repo --pdf-out audit_report.pdf --json-out audit_report.json

# Scan any public GitHub repository directly
python -m dpdp_scanner.cli https://github.com/<owner>/<repo> --pdf-out gh_audit.pdf
```

### 4. Run Tests
```bash
python -m pytest -p no:cacheprovider -v
```

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Interactive Web Dashboard |
| `GET` | `/api/health` | Service health check |
| `POST` | `/api/scan` | Scan a local directory or public GitHub URL (`{"target_path": "..."}`) |
| `GET` | `/api/scan/demo` | Scan the built-in `sample_startup_repo` |
| `GET` | `/api/report/pdf` | Download executive PDF audit report |
| `GET` | `/api/report/json` | Download structured JSON audit report |

---

## Roadmap
* Live read-only connectors for PostgreSQL, MySQL, and MongoDB
* Cross-file / inter-procedural taint tracking via Tree-sitter
* Optional local ML/NER layer (Presidio / GLiNER) for unstructured names & clinical/edtech notes
* GitHub Actions / CI-CD PR gate to block new PII log leaks before merge
