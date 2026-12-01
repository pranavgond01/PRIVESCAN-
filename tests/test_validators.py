"""Unit tests for Indian ID & PII validators."""

from dpdp_scanner.pii_detector import detect_pii_in_text
from dpdp_scanner.validators import (
    validate_aadhaar,
    validate_indian_phone,
    validate_luhn,
    validate_pan,
    validate_upi,
    verhoeff_generate_check_digit,
)


def test_aadhaar_verhoeff_valid_and_tampered():
    valid = "23456789012" + verhoeff_generate_check_digit("23456789012")
    assert validate_aadhaar(valid)[0] is True

    # Flip last digit -> Verhoeff checksum must fail
    bad_last = str((int(valid[-1]) + 1) % 10)
    tampered = valid[:-1] + bad_last
    assert validate_aadhaar(tampered)[0] is False

    # Leading 0 or 1 is invalid for Aadhaar
    bad_lead = "13456789012" + verhoeff_generate_check_digit("13456789012")
    assert validate_aadhaar(bad_lead)[0] is False


def test_pan_validation():
    assert validate_pan("ABCPD1234F")[0] is True  # P = Individual
    assert validate_pan("AAACC1234F")[0] is True  # C = Company
    assert validate_pan("ABCDE1234F")[0] is False  # D is not a valid PAN entity code
    assert validate_pan("ABEZD1234F")[0] is False  # Z invalid 4th char
    assert validate_pan("1234567890")[0] is False


def test_indian_phone_and_upi_and_luhn():
    assert validate_indian_phone("+91 9876543210")[0] is True
    assert validate_indian_phone("5876543210")[0] is False
    assert validate_upi("rahul.kumar@okaxis")[0] is True
    assert validate_upi("not-a-upi@example.com")[0] is False
    assert validate_luhn("4111111111111111")[0] is True
    assert validate_luhn("4111111111111112")[0] is False


def test_masked_vs_unmasked_aadhaar_detection():
    hits = detect_pii_in_text("Aadhaar masked: XXXX-XXXX-1234")
    assert any(h.pii_type.value == "AADHAAR" and h.is_masked for h in hits)


def test_ml_floats_and_non_card_numbers_do_not_false_positive():
    # Fractional decimals from ML weights/landmarks must never match cards/Aadhaar/phones
    ml_json = '{"min": -0.4111111111111111, "scale": 0.9876543210123456, "offset": 1234567890123456}'
    hits = detect_pii_in_text(ml_json)
    assert not any(h.pii_type.value in ("BANK_CARD", "AADHAAR", "PHONE") for h in hits)

    # Real Visa / RuPay test cards still match
    card_hits = detect_pii_in_text("payment card: 4111111111111111")
    assert any(h.pii_type.value == "BANK_CARD" for h in card_hits)
