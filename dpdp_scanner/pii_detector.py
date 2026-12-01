"""Unified PII Detection Engine for Indian personal data (values + schema/variable names)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import PIIType, Severity
from .validators import (
    mask_value,
    validate_aadhaar,
    validate_gstin,
    validate_ifsc,
    validate_indian_phone,
    validate_luhn,
    validate_pan,
    validate_upi,
)

# Regex patterns for raw value scanning (avoid matching inside floats/decimals via (?<![\d.]) / (?![\d.]))
_AADHAAR_RE = re.compile(r"(?<![\d.])([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})(?![\d.])")
_MASKED_AADHAAR_RE = re.compile(r"\b([Xx*]{4}[\s-]?[Xx*]{4}[\s-]?\d{4})\b")
_PAN_RE = re.compile(r"\b([A-Za-z]{5}[0-9]{4}[A-Za-z])\b")
_EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b")
_PHONE_RE = re.compile(r"(?<![\d.])((?:\+91[\s\-]?|0)?[6-9]\d{2}[\s\-]?\d{3}[\s\-]?\d{4})(?![\d.])")
_UPI_RE = re.compile(r"\b([a-zA-Z0-9._\-]{2,64}@[a-zA-Z]{2,20})\b")
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_GSTIN_RE = re.compile(r"\b([0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b")
_CARD_RE = re.compile(r"(?<![\d.])((?:\d{4}[\s\-]?){3}\d{4}|\d{13,19})(?![\d.])")
_CARD_IIN_RE = re.compile(
    r"^(?:4\d{12}(?:\d{3})?(?:\d{3})?"          # Visa
    r"|5[1-5]\d{14}"                             # Mastercard
    r"|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}"  # Mastercard 2-series
    r"|3[47]\d{13}"                              # Amex
    r"|6(?:011|5\d{2}|4[4-9]\d)\d{12}"           # Discover / RuPay 65
    r"|(?:60|81|82)\d{14})$"                     # RuPay
)
_PASSPORT_RE = re.compile(r"\b([A-PR-WYa-pr-wy][1-9]\d\s?\d{4}[1-9])\b")

# Indian address indicators (PIN code + street/locality words)
_INDIAN_PIN_RE = re.compile(r"\b([1-8]\d{5})\b")
_ADDRESS_KEYWORDS = (
    "nagar", "marg", "road", "rd", "street", "sector", "phase", "layout",
    "colony", "apartment", "flat", "floor", "bengaluru", "bangalore", "mumbai",
    "delhi", "hyderabad", "pune", "chennai", "kolkata", "gurugram", "noida",
    "pin", "pincode", "maharashtra", "karnataka", "tamil nadu", "uttar pradesh",
)

# Variable / column / JSON key semantic mapping
FIELD_NAME_HINTS: dict[PIIType, tuple[str, ...]] = {
    PIIType.AADHAAR: ("aadhaar", "aadhar", "uidai", "aadhaar_no", "aadhaar_number", "uid_number"),
    PIIType.PAN: ("pan", "pan_no", "pan_number", "pancard", "pan_card"),
    PIIType.PHONE: ("phone", "mobile", "mobile_no", "phone_number", "contact_no", "whatsapp", "msisdn"),
    PIIType.EMAIL: ("email", "email_id", "email_address", "user_email", "e_mail"),
    PIIType.ADDRESS: ("address", "street", "pincode", "pin_code", "postal_code", "city", "home_address", "billing_address"),
    PIIType.NAME: ("full_name", "customer_name", "user_name", "first_name", "last_name", "applicant_name", "guardian_name"),
    PIIType.UPI_ID: ("upi", "upi_id", "vpa", "virtual_payment_address"),
    PIIType.BANK_CARD: ("card_number", "cc_number", "debit_card", "credit_card", "cvv", "pan_card_num"),
    PIIType.IFSC: ("ifsc", "ifsc_code", "bank_ifsc"),
    PIIType.GSTIN: ("gstin", "gst_number", "gst_no"),
    PIIType.PASSPORT: ("passport", "passport_no", "passport_number"),
}

_SEVERITY_MAP: dict[PIIType, Severity] = {
    PIIType.AADHAAR: Severity.CRITICAL,
    PIIType.PAN: Severity.CRITICAL,
    PIIType.BANK_CARD: Severity.CRITICAL,
    PIIType.PASSPORT: Severity.HIGH,
    PIIType.UPI_ID: Severity.HIGH,
    PIIType.PHONE: Severity.HIGH,
    PIIType.EMAIL: Severity.MEDIUM,
    PIIType.ADDRESS: Severity.MEDIUM,
    PIIType.IFSC: Severity.MEDIUM,
    PIIType.GSTIN: Severity.LOW,
    PIIType.NAME: Severity.LOW,
}


@dataclass
class DetectedValue:
    pii_type: PIIType
    raw_value: str
    masked_preview: str
    confidence: float
    validated: bool
    validation_method: str
    severity: Severity
    is_masked: bool = False


def severity_for(pii_type: PIIType, is_masked: bool = False) -> Severity:
    base = _SEVERITY_MAP.get(pii_type, Severity.MEDIUM)
    if is_masked and base == Severity.CRITICAL:
        return Severity.LOW
    return base


def classify_field_name(field_name: str) -> list[PIIType]:
    """Infer likely PII types from an identifier, column, or JSON field name."""
    norm = re.sub(r"([a-z])([A-Z])", r"\1_\2", field_name).lower()
    tokens = set(re.split(r"[^a-z0-9]+", norm))
    matches: list[PIIType] = []
    for pii_type, hints in FIELD_NAME_HINTS.items():
        for h in hints:
            if h == norm or h in tokens or (len(h) >= 4 and h in norm):
                # Avoid false match of "pan" inside "company" or "panel"
                if h == "pan" and norm not in ("pan", "pan_no", "pan_num", "pan_id") and "pan_" not in norm and "_pan" not in norm:
                    continue
                if pii_type not in matches:
                    matches.append(pii_type)
                break
    return matches


def detect_pii_in_text(text: str, field_hint: str = "") -> list[DetectedValue]:
    """Detect and validate Indian PII entities in an arbitrary text snippet or cell value."""
    if not text or not isinstance(text, str):
        return []

    results: list[DetectedValue] = []
    seen_spans: set[tuple[PIIType, str]] = set()
    lower_text = text.lower()
    hint_lower = field_hint.lower()

    def _add(
        pii_type: PIIType,
        raw: str,
        conf: float,
        validated: bool,
        method: str,
        is_masked: bool = False,
    ) -> None:
        key = (pii_type, raw.strip())
        if key in seen_spans:
            return
        seen_spans.add(key)
        results.append(
            DetectedValue(
                pii_type=pii_type,
                raw_value=raw,
                masked_preview=raw if is_masked else mask_value(raw, pii_type.value),
                confidence=round(min(conf, 0.99), 2),
                validated=validated,
                validation_method=method,
                severity=severity_for(pii_type, is_masked=is_masked),
                is_masked=is_masked,
            )
        )

    # 1. Masked Aadhaar (good practice, lower severity)
    for m in _MASKED_AADHAAR_RE.finditer(text):
        _add(PIIType.AADHAAR, m.group(1), 0.92, True, "masked_aadhaar_pattern", is_masked=True)

    # 2. Unmasked Aadhaar with Verhoeff checksum
    for m in _AADHAAR_RE.finditer(text):
        raw = m.group(1)
        ok, method = validate_aadhaar(raw)
        if ok:
            boost = 0.06 if ("aadhaar" in lower_text or "aadhar" in lower_text or "aadhaar" in hint_lower) else 0.0
            _add(PIIType.AADHAAR, raw, 0.93 + boost, True, method, is_masked=False)

    # 3. GSTIN (check before PAN because GSTIN embeds a PAN)
    gstin_spans: list[str] = []
    for m in _GSTIN_RE.finditer(text):
        raw = m.group(1)
        ok, method = validate_gstin(raw)
        if ok:
            gstin_spans.append(raw)
            _add(PIIType.GSTIN, raw, 0.97, True, method)

    # 4. PAN
    for m in _PAN_RE.finditer(text):
        raw = m.group(1)
        if any(raw in g for g in gstin_spans):
            continue
        ok, method = validate_pan(raw)
        if ok:
            has_ctx = any(k in lower_text or k in hint_lower for k in ("pan", "kyc", "tax", "income"))
            conf = 0.95 if has_ctx else 0.85
            _add(PIIType.PAN, raw, conf, True, method)

    # 5. Email vs UPI (check Email first, then UPI if not a standard email TLD)
    emails_found: set[str] = set()
    for m in _EMAIL_RE.finditer(text):
        raw = m.group(1)
        emails_found.add(raw.lower())
        _add(PIIType.EMAIL, raw, 0.96, True, "email_rfc_pattern")

    for m in _UPI_RE.finditer(text):
        raw = m.group(1)
        if raw.lower() in emails_found:
            continue
        ok, method = validate_upi(raw)
        if ok:
            _add(PIIType.UPI_ID, raw, 0.94, True, method)

    # 6. Indian Mobile Number
    for m in _PHONE_RE.finditer(text):
        raw = m.group(1)
        # Skip if part of a validated Aadhaar
        digits_only = re.sub(r"[\s\-()]", "", raw)
        if any(digits_only in re.sub(r"[\s\-]", "", r.raw_value) for r in results if r.pii_type == PIIType.AADHAAR):
            continue
        ok, method = validate_indian_phone(raw)
        if ok:
            has_ctx = any(k in lower_text or k in hint_lower for k in ("phone", "mobile", "whatsapp", "+91", "tel", "call"))
            conf = 0.93 if (raw.strip().startswith("+91") or has_ctx) else 0.78
            _add(PIIType.PHONE, raw, conf, True, method)

    # 7. Payment Card (Luhn + valid card network IIN/BIN prefix)
    for m in _CARD_RE.finditer(text):
        raw = m.group(1)
        digits = re.sub(r"[\s-]", "", raw)
        if len(digits) == 12:
            continue  # 12 digits handled by Aadhaar
        if not _CARD_IIN_RE.match(digits):
            continue
        ok, method = validate_luhn(raw)
        if ok:
            _add(PIIType.BANK_CARD, raw, 0.94, True, method)

    # 8. IFSC
    for m in _IFSC_RE.finditer(text):
        raw = m.group(1)
        ok, method = validate_ifsc(raw)
        if ok:
            has_ctx = "ifsc" in lower_text or "bank" in lower_text or "ifsc" in hint_lower
            if has_ctx or re.match(r"^(HDFC|ICIC|SBIN|AXIS|KKBK|UTIB|PUNB|BARB|CNRB|YESB|IDFB)", raw):
                _add(PIIType.IFSC, raw, 0.91, True, method)

    # 9. Passport (only with explicit context to avoid false positives)
    if "passport" in lower_text or "passport" in hint_lower:
        for m in _PASSPORT_RE.finditer(text):
            _add(PIIType.PASSPORT, m.group(1), 0.88, True, "indian_passport_context")

    # 10. Indian Address heuristic (PIN code + address keyword or address field hint)
    if _INDIAN_PIN_RE.search(text) and (
        any(kw in lower_text for kw in _ADDRESS_KEYWORDS) or "address" in hint_lower
    ):
        _add(PIIType.ADDRESS, text[:80], 0.82, True, "indian_pincode_address_heuristic")

    return results
