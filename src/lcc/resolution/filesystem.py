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
Resolver that reads the license files and READMEs of a component.
"""

from __future__ import annotations

import codecs
import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from lcc.config import LCCConfig
from lcc.models import Component, LicenseEvidence
from lcc.resolution.assets import (
    absolute_path,
    is_project,
    license_files,
    readme_files,
    relative_name,
)
from lcc.resolution.base import Resolver
from lcc.resolution.license_text import identify, is_license, tags_in
from lcc.resolution.readme import UNKNOWN, licenses_in_readme

# The license that the manifest of a project package declares. Detectors set it, None when there is none.
DECLARED_KEY = "declared_license"
DECLARED_CONFIDENCE = 0.65
# A README can add a license or a term. It never proves a license.
README_CONFIDENCE = 0.4
UNKNOWN_CONFIDENCE = 0.2

_LICENSE_LIMIT = 1_000_000
_README_LIMIT = 500_000
_IN_FILE = re.compile(r"see\s+(?:the\s+)?(?:license|licence|file)\s+(?:file\s+)?in\s+(\S+)", re.IGNORECASE)


class FileSystemResolver(Resolver):
    """
    Reads only the files that ``assets`` gives to a component.
    """

    def __init__(self, config: LCCConfig) -> None:
        super().__init__(name="filesystem")
        self.config = config

    def resolve(self, component: Component) -> Iterable[LicenseEvidence]:
        files = license_files(component, self.config.exclude_patterns)
        evidences: list[LicenseEvidence] = []
        for path in files:
            evidences += self._license_evidence(component, path)
        if is_project(component):
            evidences += self._declared_evidence(component, files)
        for path in readme_files(component, self.config.exclude_patterns):
            text, _ = self._read(component, path, _README_LIMIT)
            for expression in licenses_in_readme(text or ""):
                confidence = UNKNOWN_CONFIDENCE if expression == UNKNOWN else README_CONFIDENCE
                evidences.append(self._evidence(expression, confidence, component, path, "readme"))
        return evidences

    def _license_evidence(self, component: Component, path: Path) -> Iterator[LicenseEvidence]:
        text, is_whole = self._read(component, path, _LICENSE_LIMIT)
        identified = identify(text, _LICENSE_LIMIT) if text and is_whole else None
        if identified is None:
            yield self._evidence(UNKNOWN, UNKNOWN_CONFIDENCE, component, path, "license_file")
            # The tag proves nothing here, but it can name a denied license.
            for tag in dict.fromkeys(tags_in(text or "")):
                yield self._evidence(tag, UNKNOWN_CONFIDENCE, component, path, "license_tag")
            return
        for expression in dict.fromkeys((identified.expression, *identified.readings)):
            yield self._evidence(expression, identified.confidence, component, path, "license_file")

    def _declared_evidence(self, component: Component, files: list[Path]) -> Iterator[LicenseEvidence]:
        """What the manifest of a project package says about its license."""
        declared = component.metadata.get(DECLARED_KEY)
        path = absolute_path(component, Path(component.path)) if component.path else None
        if not isinstance(declared, str) or not declared.strip() or path is None:
            return
        pointer = _IN_FILE.fullmatch(declared.strip())
        if pointer and Path(pointer[1]).name in {item.name for item in files}:
            return
        expression = declared.strip() if is_license(declared) else UNKNOWN
        confidence = UNKNOWN_CONFIDENCE if expression == UNKNOWN else DECLARED_CONFIDENCE
        evidence = self._evidence(expression, confidence, component, path, "manifest")
        evidence.source = "manifest"
        evidence.raw_data["declared"] = declared
        yield evidence

    def _evidence(self, expression: str, confidence: float, component: Component, path: Path, kind: str) -> LicenseEvidence:
        return LicenseEvidence(
            source=self.name,
            license_expression=expression,
            confidence=confidence,
            raw_data={"path": relative_name(component, path), "kind": kind},
        )

    def _read(self, component: Component, path: Path, limit: int) -> tuple[str | None, bool]:
        """The text of a file, and False when the file is longer than ``limit`` or cannot be read."""
        try:
            with path.open("rb") as handle:
                data = handle.read(limit + 1)
        except OSError as error:
            component.metadata.setdefault("resolver_errors", []).append(
                {"resolver": self.name, "error": f"could not read {relative_name(component, path)}: {error.strerror or error}"}
            )
            return None, False
        is_utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        text = data[:limit].decode("utf-16" if is_utf16 else "utf-8-sig", errors="ignore")
        return text, len(data) <= limit
