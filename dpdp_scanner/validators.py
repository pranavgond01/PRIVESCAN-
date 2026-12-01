"""Indian ID and PII cryptographic / structural validators."""

from __future__ import annotations

import re

# Verhoeff dihedral D5 multiplication table
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Verhoeff permutation table
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

# 4th character of Indian PAN indicates holder category
_PAN_ENTITY_TYPES = set("ABCFGHLJPT")

# Common Indian UPI PSP handles
_UPI_HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl",
    "paytm", "upi", "apl", "rapl", "fbl", "waaxis", "wahdfcbank",
    "waicici", "wasbi", "barodampay", "kotak", "indus", "federal",
    "jupiteraxis", "slice", "cred", "freecharge", "airtel", "jio",
}

_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def verhoeff_validate(number_str: str) -> bool:
    """Validate a numeric string using the Verhoeff checksum algorithm."""
    digits = re.sub(r"[\s-]", "", number_str)
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_generate_check_digit(partial_digits: str) -> str:
    """Compute the Verhoeff check digit for a digit string (useful for tests/fixtures)."""
    c = 0
    for i, ch in enumerate(reversed(partial_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def validate_aadhaar(raw: str) -> tuple[bool, str]:
    """Validate Indian Aadhaar number: 12 digits, first digit 2-9, Verhoeff checksum."""
    digits = re.sub(r"[\s-]", "", raw)
    if len(digits) != 12 or not digits.isdigit():
        return False, "invalid_length"
    if digits[0] in ("0", "1"):
        return False, "invalid_leading_digit"
    if len(set(digits)) == 1:
        return False, "repeated_digits"
    if not verhoeff_validate(digits):
        return False, "verhoeff_checksum_failed"
    return True, "verhoeff_checksum"


def validate_pan(raw: str) -> tuple[bool, str]:
    """Validate Indian PAN: 5 letters (4th = entity code), 4 digits, 1 letter."""
    code = raw.strip().upper()
    if not re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", code):
        return False, "invalid_format"
    if code[3] not in _PAN_ENTITY_TYPES:
        return False, "invalid_entity_code"
    return True, "pan_structure_and_entity_code"


def validate_indian_phone(raw: str) -> tuple[bool, str]:
    """Validate Indian mobile number (+91 / 0 optional, 10 digits starting 6-9)."""
    cleaned = re.sub(r"[\s\-()]", "", raw)
    if cleaned.startswith("+91"):
        cleaned = cleaned[3:]
    elif cleaned.startswith("91") and len(cleaned) == 12:
        cleaned = cleaned[2:]
    elif cleaned.startswith("0") and len(cleaned) == 11:
        cleaned = cleaned[1:]
    if len(cleaned) != 10 or not cleaned.isdigit():
        return False, "invalid_length"
    if cleaned[0] not in "6789":
        return False, "invalid_indian_prefix"
    if len(set(cleaned)) <= 2:
        return False, "low_entropy"
    return True, "indian_mobile_format"


def validate_luhn(raw: str) -> tuple[bool, str]:
    """Validate payment card number via Luhn mod-10."""
    digits = re.sub(r"[\s-]", "", raw)
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False, "invalid_length"
    if len(set(digits)) == 1:
        return False, "repeated_digits"
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10 == 0), ("luhn_checksum" if total % 10 == 0 else "luhn_failed")


def validate_gstin(raw: str) -> tuple[bool, str]:
    """Validate 15-char Indian GSTIN including embedded PAN and mod-36 check char."""
    code = raw.strip().upper()
    if not re.fullmatch(r"[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]", code):
        return False, "invalid_format"
    state_code = int(code[:2])
    if not (1 <= state_code <= 38):
        return False, "invalid_state_code"
    pan_ok, _ = validate_pan(code[2:12])
    if not pan_ok:
        return False, "invalid_embedded_pan"

    factor = 1
    total = 0
    for ch in code[:14]:
        val = _GSTIN_CHARSET.index(ch)
        prod = val * factor
        factor = 2 if factor == 1 else 1
        total += (prod // 36) + (prod % 36)
    check_idx = (36 - (total % 36)) % 36
    if _GSTIN_CHARSET[check_idx] != code[14]:
        return False, "gstin_checksum_failed"
    return True, "gstin_mod36_checksum"


def validate_ifsc(raw: str) -> tuple[bool, str]:
    """Validate Indian IFSC code: 4 alpha bank code, '0', 6 alphanumeric."""
    code = raw.strip().upper()
    if re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", code):
        return True, "ifsc_format"
    return False, "invalid_ifsc"


def validate_upi(raw: str) -> tuple[bool, str]:
    """Validate Indian UPI ID against known PSP handles."""
    s = raw.strip().lower()
    if "@" not in s or " " in s:
        return False, "invalid_upi"
    user_part, handle = s.split("@", 1)
    if not re.fullmatch(r"[a-z0-9._\-]{2,64}", user_part):
        return False, "invalid_upi_user"
    if handle in _UPI_HANDLES:
        return True, "known_upi_psp_handle"
    return False, "unknown_handle"


def mask_value(raw: str, pii_type: str) -> str:
    """Redact sensitive PII before storing in reports."""
    s = raw.strip()
    if len(s) <= 4:
        return "****"
    if pii_type == "EMAIL" and "@" in s:
        local, dom = s.split("@", 1)
        return f"{local[:2]}***@{dom}"
    if pii_type in ("AADHAAR", "BANK_CARD", "PHONE"):
        digits = re.sub(r"[\s-]", "", s)
        return f"{'*' * max(4, len(digits) - 4)}{digits[-4:]}"
    return f"{s[:2]}{'*' * max(3, len(s) - 4)}{s[-2:]}"
