from __future__ import annotations

import unittest

import pytest

from lcc.models import Component, ComponentFinding, ComponentType, LicenseEvidence
from lcc.resolution.base import Resolver
from lcc.resolution.fallback import FallbackResolver


class _FakeResolver(Resolver):
    def __init__(self, name: str, evidences: list[LicenseEvidence]) -> None:
        super().__init__(name=name)
        self._evidences = evidences

    def resolve(self, component: Component):
        return list(self._evidences)


class FallbackResolverTests(unittest.TestCase):
    def test_selects_highest_confidence(self) -> None:
        component = Component(type=ComponentType.PYTHON, name="example", version="1.0.0")
        finding = ComponentFinding(component=component)

        resolver_high = _FakeResolver(
            "high",
            [LicenseEvidence(source="sourceA", license_expression="MIT", confidence=0.9, raw_data={})],
        )
        resolver_low = _FakeResolver(
            "low",
            [LicenseEvidence(source="sourceB", license_expression="Apache-2.0", confidence=0.5, raw_data={})],
        )
        fallback = FallbackResolver([resolver_low, resolver_high])
        fallback.resolve(finding)

        self.assertEqual(finding.resolved_license, "MIT")
        self.assertAlmostEqual(finding.confidence, 0.9)
        self.assertEqual(len(finding.evidences), 2)


CHOICE = "(MIT OR GPL-3.0-or-later)"
FILES = "(GPL-3.0-only AND GPL-3.0-or-later AND LicenseRef-scancode-unknown-license-reference AND MIT) OR (GPL-3.0-only AND MIT)"


def _resolve(scans: list[str], declared: str, raw: dict | None = None) -> ComponentFinding:
    finding = ComponentFinding(component=Component(type=ComponentType.JAVASCRIPT, name="jszip", version="3.10.1"))
    FallbackResolver(
        [
            _FakeResolver("a", [LicenseEvidence(source="clearlydefined", license_expression=item, confidence=0.8, raw_data={}) for item in scans]),
            _FakeResolver("b", [LicenseEvidence(source="npm", license_expression=declared, confidence=0.6, raw_data=raw or {})]),
        ]
    ).resolve(finding)
    return finding


def test_file_scan_that_repeats_the_declared_choice_is_set_aside():
    finding = _resolve([FILES], CHOICE)
    assert [item.source for item in finding.evidences] == ["npm"]
    assert finding.resolved_license == CHOICE
    # The report still says what was left out.
    assert finding.component.metadata["evidence_set_aside"][0]["license_expression"] == FILES


@pytest.mark.parametrize(
    ("scans", "declared", "raw"),
    [
        ([f"{FILES} AND AGPL-3.0-only"], CHOICE, None),
        ([f"{FILES} AND Zlib"], CHOICE, None),
        ([FILES, "AGPL-3.0-only"], CHOICE, None),
        ([FILES, "not ( readable"], CHOICE, None),
        (["GPL-2.0-only AND MIT"], CHOICE, None),
        (["GPL-3.0-only WITH GCC-exception-3.1 AND MIT"], CHOICE, None),
        ([FILES], "MIT AND GPL-3.0-only", None),
        ([FILES], "MIT OR GPL-3.0 OR Acme", None),
        ([FILES], "MIT", None),
        ([FILES], CHOICE, {"assumed_version": "3.10.1"}),
    ],
)
def test_file_scan_counts_in_every_other_case(scans, declared, raw):
    finding = _resolve(scans, declared, raw)
    assert [item.source for item in finding.evidences] == ["clearlydefined"] * len(scans) + ["npm"]
    assert "evidence_set_aside" not in finding.component.metadata


if __name__ == "__main__":
    unittest.main()
