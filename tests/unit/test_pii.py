import pytest
from hypothesis import given
from hypothesis import strategies as st

from voice_audit.pii import (
    PiiKind,
    classify_number,
    find_pii,
    is_indian_mobile,
    luhn_check_digit,
    luhn_valid,
    mask,
    mask_long_numbers,
    redact,
    verhoeff_check_digit,
    verhoeff_valid,
)

digit_strings = st.text(alphabet="0123456789", min_size=1, max_size=30)

# Visa's published test number; a synthetic Aadhaar built with the (separately
# verified) check-digit function; a synthetic mobile number.
VISA = "4111111111111111"
AADHAAR = "23456789012" + verhoeff_check_digit("23456789012")
MOBILE = "9876543210"


class TestVerhoeff:
    @pytest.mark.parametrize(
        ("number", "valid"),
        # Published worked example: the check digit of 236 is 3.
        [("2363", True), ("2360", False), ("2364", False), ("0", True)],
    )
    def test_known_values(self, number: str, *, valid: bool) -> None:
        assert verhoeff_valid(number) is valid

    def test_published_check_digit(self) -> None:
        assert verhoeff_check_digit("236") == "3"

    def test_detects_adjacent_transposition(self) -> None:
        assert not verhoeff_valid("2633")

    @pytest.mark.parametrize(
        "bad", ["", "12a4", "\N{ARABIC-INDIC DIGIT ONE}\N{ARABIC-INDIC DIGIT TWO}"]
    )
    def test_rejects_non_ascii_digit_input(self, bad: str) -> None:
        assert not verhoeff_valid(bad)

    @given(digit_strings)
    def test_check_digit_round_trip(self, payload: str) -> None:
        assert verhoeff_valid(payload + verhoeff_check_digit(payload))

    @given(digit_strings, st.data())
    def test_detects_every_single_digit_error(
        self, payload: str, data: st.DataObject
    ) -> None:
        number = payload + verhoeff_check_digit(payload)
        position = data.draw(st.integers(0, len(number) - 1))
        replacement = data.draw(st.sampled_from("0123456789"))
        corrupted = number[:position] + replacement + number[position + 1 :]
        assert verhoeff_valid(corrupted) is (corrupted == number)

    def test_check_digit_rejects_bad_payload(self) -> None:
        with pytest.raises(ValueError, match="ASCII digits"):
            verhoeff_check_digit("12x")


class TestLuhn:
    @pytest.mark.parametrize(
        ("number", "valid"),
        [(VISA, True), ("79927398713", True), ("79927398710", False), ("", False)],
    )
    def test_known_values(self, number: str, *, valid: bool) -> None:
        assert luhn_valid(number) is valid

    @given(digit_strings)
    def test_check_digit_round_trip(self, payload: str) -> None:
        assert luhn_valid(payload + luhn_check_digit(payload))

    def test_check_digit_rejects_bad_payload(self) -> None:
        with pytest.raises(ValueError, match="ASCII digits"):
            luhn_check_digit("")


class TestMobile:
    @pytest.mark.parametrize(
        ("digits", "expected"),
        [
            (MOBILE, True),
            ("91" + MOBILE, True),
            ("0" + MOBILE, True),
            ("5876543210", False),  # mobiles start 6-9
            ("1234", False),
            ("92" + MOBILE, False),  # wrong country code
            ("1" + MOBILE, False),  # wrong trunk prefix
        ],
    )
    def test_is_indian_mobile(self, digits: str, *, expected: bool) -> None:
        assert is_indian_mobile(digits) is expected


class TestClassifyNumber:
    @pytest.mark.parametrize(
        ("digits", "kind"),
        [
            (MOBILE, PiiKind.PHONE),
            ("91" + MOBILE, PiiKind.PHONE),
            (AADHAAR, PiiKind.AADHAAR),
            (VISA, PiiKind.CARD),
            ("4111111111111112", None),  # Luhn fails
            ("134567890121", None),  # Aadhaar never starts with 0/1
            ("123456", None),  # OTP-length numbers are not PII here
            ("12ab", None),
        ],
    )
    def test_classification(self, digits: str, kind: PiiKind | None) -> None:
        assert classify_number(digits) is kind


class TestFindPii:
    def test_separated_numbers(self) -> None:
        text = "card 4111 1111 1111 1111 and phone +91 98765-43210"
        kinds = [(m.kind, m.value) for m in find_pii(text)]
        assert kinds == [(PiiKind.CARD, VISA), (PiiKind.PHONE, "91" + MOBILE)]

    def test_aadhaar_in_groups_of_four(self) -> None:
        (match,) = find_pii("my aadhaar is 2345 6789 0124 ok")
        assert match.kind is PiiKind.AADHAAR
        assert match.value == AADHAAR

    def test_span_covers_the_original_text(self) -> None:
        text = "call 98765 43210 now"
        (match,) = find_pii(text)
        assert text[match.start : match.end] == "98765 43210"

    def test_number_glued_to_trailing_digit_group_is_split(self) -> None:
        # The maximal run "9876543210 5" is not PII, its prefix is.
        (match,) = find_pii(f"{MOBILE} 5")
        assert match.value == MOBILE

    def test_two_numbers_in_one_run(self) -> None:
        values = [m.value for m in find_pii(f"{MOBILE} 9876543211")]
        assert values == [MOBILE, "9876543211"]

    def test_pan_and_email(self) -> None:
        matches = find_pii("pan abcpe1234f mail a.b@bank.co.in")
        assert [(m.kind, m.value) for m in matches] == [
            (PiiKind.PAN, "abcpe1234f"),
            (PiiKind.EMAIL, "a.b@bank.co.in"),
        ]

    def test_pan_holder_type_letter_is_checked(self) -> None:
        assert find_pii("abcde1234f") == []  # 'd' is not a PAN holder type

    def test_no_pii_in_plain_text(self) -> None:
        assert find_pii("your emi of 12000 is due on 5 march") == []

    def test_digit_flood_is_linear(self) -> None:
        flood = " ".join("1" for _ in range(20_000))
        assert find_pii(flood) == []


class TestMask:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (MOBILE, "******3210"),
            ("98765 43210", "***** *3210"),
            ("abcpe1234f", "******234f"),
            ("1234", "****"),
            ("", ""),
        ],
    )
    def test_mask(self, value: str, expected: str) -> None:
        assert mask(value) == expected

    @given(st.text())
    def test_length_preserved_and_at_most_four_visible(self, value: str) -> None:
        masked = mask(value)
        assert len(masked) == len(value)
        visible = [
            c for c, m in zip(value, masked, strict=True) if c.isalnum() and c == m
        ]
        assert len(visible) <= 4


class TestRedact:
    def test_redacts_every_kind(self) -> None:
        text = f"pan abcpe1234f card {VISA} phone {MOBILE}"
        result = redact(text)
        for secret in ("abcpe1234f", VISA, MOBILE):
            assert secret not in result
        assert result.startswith("pan ******234f card ************1111")

    def test_overlapping_matches_hide_union(self) -> None:
        # The phone number is also inside the e-mail address.
        text = f"{MOBILE}@bank.com"
        result = redact(text)
        assert MOBILE not in result
        assert len(result) == len(text)

    @given(st.text(), st.sampled_from([VISA, MOBILE, AADHAAR, "abcpe1234f"]))
    def test_planted_pii_never_survives(self, noise: str, secret: str) -> None:
        text = f"{noise} {secret} {noise}"
        result = redact(text)
        assert len(result) == len(text)
        assert secret not in result.replace(noise, "")


class TestMaskLongNumbers:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("ref 1" + VISA, "ref *************1111"),  # glued digit: masked anyway
            ("emi 12000 on 5th", "emi 12000 on 5th"),  # short numbers kept
            ("1234 5678", "**** 5678"),  # exactly 8 digits
            ("1234567", "1234567"),  # 7 digits
        ],
    )
    def test_mask_long_numbers(self, text: str, expected: str) -> None:
        assert mask_long_numbers(text) == expected

    @given(st.text())
    def test_length_preserved(self, text: str) -> None:
        assert len(mask_long_numbers(text)) == len(text)
