# Copyright 2025 Ajay Pundhir
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Fallback resolution chain controller.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from lcc.models import ComponentFinding, LicenseEvidence
from lcc.policy.expression import (
    Compound,
    ExpressionError,
    License,
    is_known_license,
    is_unresolved,
    parse_expression,
)
from lcc.resolution.base import Resolver
from lcc.resolution.license_text import REGISTRY_LIMIT, UNKNOWN

# A claim of someone about a component. It does not clear a license file that LCC cannot read.
_CLAIMS = frozenset({"ai-model-card", "manifest"})
_CLAIM_CONFIDENCE = 0.4
_REGISTRIES = frozenset({"npm", "pypi"})
# ScanCode uses it for words that only point to a license. It names none.
_NO_NAMES = frozenset({"licenseref-scancode-unknown-license-reference"})


class FallbackResolver:
    """
    Executes resolvers in priority order and aggregates evidence.
    """

    def __init__(self, resolvers: Iterable[Resolver]) -> None:
        self.resolvers = list(resolvers)

    def resolve(self, finding: ComponentFinding) -> None:
        seen: set[tuple[str, str]] = set()
        resolution_path: list[str] = []
        is_unread = False
        for resolver in self.resolvers:
            try:
                evidences = list(resolver.resolve(finding.component))
            except Exception as exc:  # pragma: no cover - safety net
                finding.component.metadata.setdefault("resolver_errors", []).append({
                    "resolver": resolver.name,
                    "error": str(exc),
                })
                continue
            if evidences:
                resolution_path.append(resolver.name)
            for evidence in evidences:
                if evidence.source in _REGISTRIES and len(evidence.license_expression) > REGISTRY_LIMIT:
                    evidence.license_expression = UNKNOWN
                    is_unread = True
                key = (evidence.source, evidence.license_expression)
                if key in seen:
                    continue
                seen.add(key)
                finding.evidences.append(evidence)
                assumed = evidence.raw_data.get("assumed_version") if isinstance(evidence.raw_data, dict) else None
                if assumed and finding.component.version in (None, "*"):
                    assumption = {"type": "version", "value": assumed, "source": evidence.source}
                    assumptions = finding.component.metadata.setdefault("assumptions", [])
                    if assumption not in assumptions:
                        assumptions.append(assumption)
                    finding.component.metadata.setdefault("assumed_version", assumed)
                    # Actually update the component version with the assumed version
                    finding.component.version = assumed
                    finding.component.metadata["version_source"] = "assumed_from_" + evidence.source
        if resolution_path:
            finding.component.metadata.setdefault("resolution_path", resolution_path)
        _set_aside_file_scan(finding)
        if finding.evidences:
            # The long license field of a registry can name any license, so nothing else clears it.
            if is_unread or any(_is_unread_license_file(evidence) for evidence in finding.evidences):
                for evidence in finding.evidences:
                    if is_unread or evidence.source in _CLAIMS:
                        evidence.confidence = min(evidence.confidence, _CLAIM_CONFIDENCE)
            # An "UNKNOWN" from one source says nothing against a license that another source names.
            best = max(finding.evidences, key=lambda ev: (not is_unresolved(ev.license_expression), ev.confidence))
            finding.resolved_license = best.license_expression
            finding.confidence = 0.0 if is_unresolved(best.license_expression) else best.confidence
        else:
            finding.resolved_license = None
            finding.confidence = 0.0


def _set_aside_file_scan(finding: ComponentFinding) -> None:
    """Leave out the answer of ClearlyDefined when it only repeats the licenses of a choice that the registry declares.

    ClearlyDefined joins what it finds in the files. For a package with
    "MIT OR GPL-3.0-or-later" that can give "GPL-3.0-only AND MIT", and the choice is lost.
    """
    scans = [evidence for evidence in finding.evidences if evidence.source == "clearlydefined"]
    scanned = [_names(evidence.license_expression) for evidence in scans]
    if not scans or not any(scanned) or None in scanned:
        return
    for evidence in finding.evidences:
        # With an assumed version, the two can speak about different versions.
        if evidence.source not in _REGISTRIES or (isinstance(evidence.raw_data, dict) and evidence.raw_data.get("assumed_version")):
            continue
        declared = _names(evidence.license_expression)
        if declared and _is_known_choice(evidence.license_expression) and all(names is not None and names <= declared for names in scanned):
            finding.component.metadata["evidence_set_aside"] = [
                {"source": scan.source, "license_expression": scan.license_expression, "reason": f"{evidence.source} declares a choice of these licenses"}
                for scan in scans
            ]
            finding.evidences = [item for item in finding.evidences if item.source != "clearlydefined"]
            return


def _names(text: str) -> set[str] | None:
    """The licenses in an expression. "Only" and "or later" of one GNU version count as the same. None when it cannot be read."""
    try:
        licenses = _licenses(parse_expression(text))
    except ExpressionError:
        return None
    return {re.sub(r"(?:-only|-or-later|\+)(?= |$)", "", str(item).lower()) for item in licenses} - _NO_NAMES


def _licenses(expression: License | Compound) -> Iterator[License]:
    if isinstance(expression, License):
        yield expression
    else:
        for term in expression.terms:
            yield from _licenses(term)


def _is_known_choice(text: str) -> bool:
    expression = parse_expression(text)
    return isinstance(expression, Compound) and expression.operator == "OR" and all(is_known_license(item.name) for item in _licenses(expression))


def _is_unread_license_file(evidence: LicenseEvidence) -> bool:
    raw = evidence.raw_data
    return isinstance(raw, dict) and raw.get("kind") == "license_file" and is_unresolved(evidence.license_expression)
