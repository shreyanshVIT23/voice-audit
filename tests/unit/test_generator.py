import random
from collections import Counter
from datetime import timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from voice_audit.engine import AuditEngine
from voice_audit.generator import (
    METADATA_POLICIES,
    TRANSCRIPT_POLICIES,
    GeneratorConfig,
    disguise,
    fake_aadhaar,
    fake_card,
    fake_mobile,
    fake_pan,
    format_number,
    generate,
    group_digits,
    spell_digits,
)
from voice_audit.normalize import normalize_text
from voice_audit.pii import PiiKind, classify_number, find_pii
from voice_audit.policies import PolicySet

IST = timezone(timedelta(hours=5, minutes=30))
seeds = st.integers(min_value=0, max_value=2**32)


class TestFakeIdentifiers:
    @given(seeds)
    def test_values_are_valid_pii(self, seed: int) -> None:
        rng = random.Random(seed)
        assert classify_number(fake_mobile(rng)) is PiiKind.PHONE
        assert classify_number(fake_card(rng)) is PiiKind.CARD
        assert classify_number(fake_aadhaar(rng)) in {PiiKind.AADHAAR, PiiKind.PHONE}
        (match,) = find_pii(normalize_text(fake_pan(rng)))
        assert match.kind is PiiKind.PAN


class TestNumberFormatting:
    def test_spell_digits(self) -> None:
        assert spell_digits("905") == "nine zero five"

    def test_group_digits(self) -> None:
        assert group_digits("98765", 2, "-") == "98-76-5"

    @given(seeds)
    def test_every_format_normalises_back(self, seed: int) -> None:
        rng = random.Random(seed)
        number = fake_mobile(rng)
        rendered = format_number(number, rng, spoken=rng.random() < 0.5)
        (match,) = find_pii(normalize_text(rendered))
        assert match.value == number


class TestDisguise:
    def test_changes_text(self) -> None:
        rng = random.Random(1)
        sample = "please share the otp code 123456 now " * 3
        assert disguise(sample, rng) != sample

    @given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 '.,"), seeds)
    def test_meaning_preserved_after_normalisation(self, text: str, seed: int) -> None:
        disguised = disguise(text, random.Random(seed))
        assert normalize_text(disguised).endswith(normalize_text(text))


class TestGeneratorConfig:
    def test_defaults_valid(self) -> None:
        assert GeneratorConfig().seed == 7

    @pytest.mark.parametrize("rate", [-0.1, 1.5])
    def test_rates_validated(self, rate: float) -> None:
        with pytest.raises(ValueError, match="dnc_rate must be within"):
            GeneratorConfig(dnc_rate=rate)


class TestGenerate:
    def test_negative_count_rejected(self) -> None:
        with pytest.raises(ValueError, match="count must be"):
            list(generate(-1))

    def test_deterministic_per_seed(self) -> None:
        first = list(generate(50, GeneratorConfig(seed=3)))
        second = list(generate(50, GeneratorConfig(seed=3)))
        other = list(generate(50, GeneratorConfig(seed=4)))
        assert first == second
        assert first != other

    def test_ids_unique_and_labels_aligned(self) -> None:
        pairs = list(generate(200))
        ids = [call.call_id for call, _ in pairs]
        assert len(set(ids)) == len(ids)
        assert all(call.call_id == truth.call_id for call, truth in pairs)

    def test_labels_only_name_known_policies(self, default_policies: PolicySet) -> None:
        known = {policy.id for policy in default_policies.policies}
        assert set(TRANSCRIPT_POLICIES) | set(METADATA_POLICIES) <= known
        for _, truth in generate(300):
            assert set(truth.expected) <= known

    def test_mix_covers_every_policy_and_scenario(self) -> None:
        config = GeneratorConfig(off_hours_rate=0.2, dnc_rate=0.2)
        policies: Counter[str] = Counter()
        tags: Counter[str] = Counter()
        for _, truth in generate(2_000, config):
            policies.update(truth.expected)
            tags.update(truth.tags)
        assert set(policies) == set(TRANSCRIPT_POLICIES) | set(METADATA_POLICIES)
        for tag in ("adversarial", "paraphrase", "spoken_digits", "late_disclosure"):
            assert tags[tag] > 0
        assert sum(n for t, n in tags.items() if t.startswith("hard_negative:")) > 0

    def test_off_hours_label_matches_start_time(self) -> None:
        config = GeneratorConfig(off_hours_rate=0.5)
        for call, truth in generate(300, config):
            hour = call.started_at.astimezone(IST).hour
            assert ("call_hours" in truth.expected) is not (9 <= hour < 21)

    def test_rates_of_zero_give_clean_calls(self) -> None:
        config = GeneratorConfig(
            violation_rate=0,
            hard_negative_rate=0,
            off_hours_rate=0,
            dnc_rate=0,
            adversarial_rate=0,
            paraphrase_rate=0,
        )
        for _, truth in generate(100, config):
            assert truth.expected == ()
            assert truth.tags == ()

    def test_engine_agrees_with_labels_except_paraphrases(
        self, engine: AuditEngine
    ) -> None:
        """End-to-end agreement: the generator and the auditor are consistent.

        Paraphrased violations are excluded on purpose: they are designed to
        defeat the pattern detectors and are measured as recall loss instead.
        """
        config = GeneratorConfig(seed=99, off_hours_rate=0.1, dnc_rate=0.1)
        for call, truth in generate(1_500, config):
            if "paraphrase" in truth.tags:
                continue
            found = {v.policy_id for v in engine.audit(call).violations}
            assert found == set(truth.expected), (call.call_id, truth.tags)
