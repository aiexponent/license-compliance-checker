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
Go ecosystem detector implementation.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

from lcc.detection.base import LONGEST_PATH, Detector
from lcc.models import Component, ComponentType
from lcc.resolution.assets import NO_REGISTRY_KEY, PROJECT_KEY

# Name, version and details. A version of None with a "replace" entry is a folder on disk.
ModuleSpec = tuple[str, str | None, dict[str, Any]]
# Keyword, words and comment.
Statement = tuple[str, list[str], str]
Replacements = dict[tuple[str, str | None], list[str]]

_WORK_WORDS = frozenset({"go", "toolchain", "godebug", "use", "replace"})
_MOD_WORDS = frozenset({"module", "go", "toolchain", "godebug", "require", "replace", "exclude", "retract", "tool", "ignore"})
# Lists of older tools that LCC does not read.
_UNREAD = ("Gopkg.lock", "Gopkg.toml", "glide.lock", "glide.yaml")


class GoDetector(Detector):
    """
    Detects Go modules by inspecting go.mod and go.sum files.
    """

    def __init__(self) -> None:
        super().__init__(name="go")
        self.root = Path()

    def supports(self, project_root: Path) -> bool:
        return bool(self._find(project_root, ".mod") or self._find(project_root, ".sum") or self.find(project_root, "go.work", "modules.txt", *_UNREAD))

    def _find(self, project_root: Path, ending: str) -> list[Path]:
        """go.mod and go.sum files, also those with another name for "-modfile". Such a pair has the same name."""
        partner = {".mod": ".sum", ".sum": ".mod"}[ending]
        return [path for path in self.find(project_root, f"*{ending}") if path.stem == "go" or path.with_suffix(partner).is_file()]

    def discover(self, project_root: Path) -> Sequence[Component]:
        self.root = project_root
        components: dict[tuple[str, str, Path | None], Component] = {}
        manifests = self._find(project_root, ".mod")
        folders = {path.parent for path in manifests if path.name == "go.mod"}

        def register(path: Path, modules: Iterable[ModuleSpec], **details: Any) -> None:
            for name, version, metadata in modules:
                folder = metadata.get("replaced_by_folder")
                place = Path(os.path.normpath(path.parent / folder)) if folder else None
                key = (name, version or "*", place)
                if key not in components:
                    components[key] = Component(
                        type=ComponentType.GO,
                        name=name,
                        version=version or "*",
                        metadata={"sources": [], "project_root": str(project_root)},
                    )
                if place:
                    components[key].metadata.update({NO_REGISTRY_KEY: True, "version_spec": folder})
                if place in folders:
                    # Another module of this project. The license file beside its go.mod counts for it.
                    components[key].metadata[PROJECT_KEY] = True
                    components[key].path = (place / "go.mod").relative_to(project_root)
                source = path.relative_to(project_root).as_posix()
                components[key].metadata["sources"].append({"source": source, **metadata, **details, "project_root": str(project_root)})

        # A go.work file replaces modules for every go.mod below it.
        works = {path.parent: self._statements(path, _WORK_WORDS) for path in self.find(project_root, "go.work")}
        for path in manifests:
            statements = self._statements(path, _MOD_WORDS)
            above = next((folder for folder in path.parents if folder in works), None)
            work = _replacements(works[above], os.path.relpath(above, path.parent)) if above else {}
            prefix = path.parent.relative_to(project_root).as_posix()
            modules = _modules(statements, {**_replacements(statements), **work})
            register(path, modules, **({"module_prefix": prefix} if prefix != "." else {}))
        for path in self._find(project_root, ".sum"):
            register(path, _checksums(self.read_text(path, errors="replace") or ""))
        for path in self.find(project_root, "modules.txt"):
            if path.parent.name == "vendor":
                register(path, _vendored(self.read_text(path, errors="replace") or ""))
        self.report_unread_files(project_root, *_UNREAD, read=folders)

        for component in components.values():
            is_direct = not any(source.get("indirect") for source in component.metadata["sources"])
            component.metadata["is_direct"] = is_direct
            component.metadata["dependency_depth"] = 0 if is_direct else 1
            component.metadata["parent_packages"] = []
            component.metadata["dependency_source"] = "manifest"  # go.mod is both manifest and lock

        return list(components.values())

    def _statements(self, path: Path, known: frozenset[str]) -> list[Statement]:
        """The statements of a go.mod or go.work file. One that Go does not have is a problem."""
        statements = []
        for number, kind, words, comment in _statements(self.read_text(path, errors="replace") or ""):
            if kind in known:
                statements.append((kind, words, comment))
            else:
                self.report_line(path, number, " ".join([kind, *words]))
        for kind, words, _ in statements:
            if kind != "use" or not words:
                continue
            if len(words[0]) > LONGEST_PATH:
                self.report_problem(path, f"it uses a folder with a very long name: {words[0][:100]}")
                continue
            folder = Path(os.path.normpath(path.parent / words[0]))
            if folder != self.root and self.root not in folder.parents:
                self.report_problem(path, f"it uses {words[0]}, which is outside the scanned folder")
            elif not os.path.isfile(folder / "go.mod"):
                self.report_problem(path, f"it uses {words[0]}, which has no go.mod")
        return statements


def _statements(text: str) -> Iterator[tuple[int, str, list[str], str]]:
    """Every statement as its line, keyword, words and comment. A block repeats the keyword for each line."""
    block = ""
    for number, raw in enumerate(text.splitlines(), start=1):
        line, _, comment = raw.partition("//")
        words = [word.strip("\"`") for word in line.split()]
        if words and block and words[0] == ")":
            block = ""
        elif block and words:
            yield number, block, words, comment
        elif len(words) > 1 and words[1] == "(":
            block = words[0]
        elif words and words[0].endswith("("):
            block = words[0][:-1]
        elif words:
            yield number, words[0], words[1:], comment


def _replacements(statements: list[Statement], folder: str = "") -> Replacements:
    """What each module is replaced by, for one version or for all. ``folder`` is where a path on disk starts."""
    found: Replacements = {}
    for kind, words, _ in statements:
        if kind == "replace" and "=>" in words:
            place = words.index("=>")
            target = words[place + 1 :]
            found[(words[0], words[1] if place > 1 else None)] = [os.path.join(folder, *target)] if len(target) == 1 else target
    return found


def _modules(statements: list[Statement], replaced: Replacements) -> Iterator[ModuleSpec]:
    """The modules that a go.mod requires, after the ``replace`` statements."""
    for kind, words, comment in statements:
        if kind != "require" or not words:
            continue
        name, version = words[0], words[1] if len(words) > 1 else None
        metadata = {"indirect": True} if "indirect" in comment.split() else {}
        yield _after_replace(name, version, replaced.get((name, version)) or replaced.get((name, None)), metadata)


def _after_replace(name: str, version: str | None, target: list[str] | None, metadata: dict[str, Any]) -> ModuleSpec:
    if not target:
        return name, version, metadata
    metadata["replace"] = {"module": target[0], "version": target[1] if len(target) > 1 else None}
    if len(target) > 1:
        return target[0], target[1], metadata
    return name, None, {**metadata, "replaced_by_folder": target[0]}


def _checksums(text: str) -> Iterator[ModuleSpec]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 2 and not line.startswith("#"):
            found.setdefault((words[0], words[1].removesuffix("/go.mod")), {})["checksum"] = words[2] if len(words) > 2 else None
    for (name, version), metadata in found.items():
        yield name, version, metadata


def _vendored(text: str) -> Iterator[ModuleSpec]:
    """Lines such as ``# name v1.0.0``, ``# name v1.0.0 => other v2.0.0`` and ``# name => ./folder``."""
    lines = text.splitlines()
    for line, following in zip(lines, [*lines[1:], ""], strict=False):
        words = line[2:].split() if line.startswith("# ") else []
        if len(words) < 2:
            continue
        metadata: dict[str, Any] = {"vendor": True}
        if following.strip().startswith("## explicit"):
            metadata["explicit"] = True
        target = words[words.index("=>") + 1 :] if "=>" in words else None
        yield _after_replace(words[0], words[1] if words[1] != "=>" else None, target, metadata)
