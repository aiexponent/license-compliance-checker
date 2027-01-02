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
High-level orchestration for running scans.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path

from lcc.config import LCCConfig
from lcc.detection.base import Detector
from lcc.detection.unsupported import MESSAGE as UNSUPPORTED
from lcc.detection.unsupported import unsupported_lists
from lcc.models import (
    Component,
    ComponentFinding,
    ComponentType,
    LicenseEvidence,
    ScanReport,
    ScanSummary,
)
from lcc.resolution.base import Resolver
from lcc.resolution.fallback import FallbackResolver
from lcc.utils.fs import SKIPPED_FOLDERS, is_excluded

# Registries answer slowly, so LCC asks for this many packages at the same time.
_LOOKUPS = 8
# These start a big program or a language model. They work on one package at a time.
_ONE_AT_A_TIME = frozenset({"scancode", "ai-llm"})


class Scanner:
    """
    Coordinates detectors and resolvers to produce a ScanReport.
    """

    def __init__(self, detectors: Iterable[Detector], resolvers: Iterable[Resolver], config: LCCConfig):
        self.detectors = list(detectors)
        self.resolvers = list(resolvers)
        self.config = config

    def scan(
        self,
        project_root: Path,
        progress_callback: Callable[[str, str, int, int], None] | None = None,
        check_vulnerabilities: bool = False,
    ) -> ScanReport:
        start = time.time()
        # Files of a component are looked up below this folder, never below the current one.
        project_root = Path(os.path.abspath(project_root))
        findings: list[ComponentFinding] = []
        errors: list[str] = []
        coverage_warnings: list[str] = []
        for index, detector in enumerate(self.detectors, start=1):
            # Pass config to detector for exclusion pattern checking
            detector.set_config(self.config)
            detector.reset()
            try:
                components = detector.discover(project_root) if detector.supports(project_root) else None
            except Exception as error:
                # The other detectors still run. The error makes clear that the result is not complete.
                detail = " ".join(f"{type(error).__name__}: {error}".split())
                errors.append(f"could not read {project_root}: the {detector.name} detector stopped ({detail[:300]})")
                components = []
            errors += [f"could not read {path}: {reason}" for path, reason in detector.problems]
            coverage_warnings += detector.coverage_warnings
            if components is None:
                continue
            for component in components:
                component.metadata.setdefault("project_root", str(project_root))
                findings.append(ComponentFinding(component=component))
            if progress_callback:
                progress_callback("detector", detector.name, index, len(self.detectors))

        coverage_warnings += [
            f"{path}: LCC does not follow links to a folder outside the scanned one. Scan that folder to see what is in it."
            for path in _linked_folders(project_root, self.config.exclude_patterns)
        ]

        # A license file is a component too, but it says nothing about the packages of the project.
        has_packages = any(finding.component.type is not ComponentType.GENERIC for finding in findings)
        for path in unsupported_lists(project_root, self.config.exclude_patterns):
            if has_packages:
                coverage_warnings.append(f"{path.relative_to(project_root).as_posix()}: {UNSUPPORTED}")
            else:
                # Without this, the report looks as if LCC checked all packages.
                errors.append(f"could not read {path}: {UNSUPPORTED}")

        for index, finding in enumerate(self._resolve(findings), start=1):
            if progress_callback:
                progress_callback("resolver", finding.component.name, index, len(findings))

        coverage_warnings += _without_clearly_defined(findings)
        resolved = sum(1 for finding in findings if finding.resolved_license)

        # Security Scan
        vuln_count = 0
        if check_vulnerabilities:
            from lcc.security.scanner import SecurityScanner
            security_scanner = SecurityScanner()
            if progress_callback:
                progress_callback("security", "OSV", 1, 1)
            vuln_count = security_scanner.scan_findings(findings)

        summary = ScanSummary(
            component_count=len(findings),
            violations=0,
            duration_seconds=time.time() - start,
            context={
                "detectors": [detector.name for detector in self.detectors],
                "resolvers": [resolver.name for resolver in self.resolvers],
                "resolved": resolved,
                "vulnerabilities": vuln_count,
                "coverage_warnings": list(dict.fromkeys(coverage_warnings)),
            },
        )

        return ScanReport(findings=findings, summary=summary, errors=list(dict.fromkeys(errors)))

    def _resolve(self, findings: list[ComponentFinding]) -> Iterator[ComponentFinding]:
        """Look up every finding, and give each one back when it is done. The order of ``findings`` does not change.

        The threads are daemons and not a pool, because Python waits for a pool
        before it ends, also after Ctrl-C.
        """
        fallback = FallbackResolver([_OneAtATime(item) if item.name in _ONE_AT_A_TIME else item for item in self.resolvers])
        waiting = deque(findings)
        done: queue.Queue[ComponentFinding | Exception] = queue.Queue()

        def work() -> None:
            while True:
                try:
                    finding = waiting.popleft()
                except IndexError:
                    return
                try:
                    fallback.resolve(finding)
                    done.put(finding)
                except Exception as error:
                    done.put(error)

        for _ in range(min(_LOOKUPS, len(findings))):
            threading.Thread(target=work, name="lcc-lookup", daemon=True).start()
        try:
            for _ in range(len(findings)):
                result = _next(done)
                if isinstance(result, Exception):
                    raise result
                yield result
        finally:
            waiting.clear()


class _OneAtATime(Resolver):
    """A resolver that only one thread can use."""

    def __init__(self, resolver: Resolver) -> None:
        super().__init__(resolver.name)
        self.resolver = resolver
        self.lock = threading.Lock()

    def resolve(self, component: Component) -> list[LicenseEvidence]:
        with self.lock:
            return list(self.resolver.resolve(component))


def _next(done: queue.Queue[ComponentFinding | Exception]) -> ComponentFinding | Exception:
    """The next result. It wakes up now and then, because Windows does not see Ctrl-C while it waits."""
    while True:
        try:
            return done.get(timeout=0.5)
        except queue.Empty:
            continue


def _without_clearly_defined(findings: list[ComponentFinding]) -> list[str]:
    """One line for the packages that have a license, but only because another source did answer."""
    names = [
        finding.component.name
        for finding in findings
        if finding.confidence and any(error["resolver"] == "clearlydefined" for error in finding.component.metadata.get("resolver_errors", []))
    ]
    if not names:
        return []
    shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
    count = f"{len(names)} package" + ("s" if len(names) > 1 else "")
    return [f"ClearlyDefined gave no answer for {count} ({shown}). Their license comes only from other sources, such as the registry. Scan again to check it."]


def _linked_folders(root: Path, exclude: Sequence[str]) -> list[str]:
    """Links to folders outside ``root``. LCC does not go there, because such a link can lead to the whole disk."""
    found = []
    inside = root.resolve()
    for current, folders, _ in os.walk(root):
        place = Path(current)
        folders[:] = sorted(name for name in folders if name not in SKIPPED_FOLDERS and not is_excluded(place / name, root, exclude))
        for path in (place / name for name in folders):
            if path.is_symlink() and inside not in (path.resolve(), *path.resolve().parents):
                found.append(path.relative_to(root).as_posix())
    return found
