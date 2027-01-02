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
Package lists of ecosystems that LCC does not support.

LCC names them, so that nobody reads a report without problems as an answer for
packages that LCC never saw.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Sequence
from pathlib import Path

from lcc.utils.fs import SKIPPED_FOLDERS, find_files

_NAMES = (
    *("composer.json", "composer.lock"),  # PHP
    *("Podfile", "Podfile.lock", "Package.swift", "Package.resolved", "Cartfile", "Cartfile.resolved"),  # Swift and Objective-C
    *("pubspec.yaml", "pubspec.lock"),  # Dart
    *("mix.exs", "mix.lock", "rebar.config", "rebar.lock"),  # Elixir and Erlang
    *("*.cabal", "cabal.project", "cabal.project.freeze", "stack.yaml", "stack.yaml.lock"),  # Haskell
    *("cpanfile", "cpanfile.snapshot"),  # Perl
    "renv.lock",  # R
    *("vcpkg.json", "conanfile.txt", "conanfile.py", "conan.lock"),  # C and C++
    "flake.nix",
    "project.clj",  # Clojure
    "build.sbt",  # Scala
    "dub.json",  # D
    "dotnet-tools.json",
)
# Other tools use these names too, so the content has to fit.
_WITH_CONTENT = {
    "DESCRIPTION": re.compile(r"^Package:", re.MULTILINE),  # R
    "Chart.yaml": re.compile(r"^dependencies:", re.MULTILINE),  # Helm
    "meta.yaml": re.compile(r"^requirements:", re.MULTILINE),  # a conda recipe
    "Project.toml": re.compile(r"^\[deps\]", re.MULTILINE),  # Julia
    "Manifest.toml": re.compile(r"^(?:manifest_format|julia_version)\b|^\[\[deps\.", re.MULTILINE),
    "extensions.xml": re.compile(r"<extension>"),  # Maven, in the folder .mvn
}
# The tables of a JSON file that name packages. Without them there is nothing to check.
_TABLES = {
    "composer.json": frozenset({"require", "require-dev"}),
    "vcpkg.json": frozenset({"dependencies"}),
    "dub.json": frozenset({"dependencies"}),
}
_SWIFT_PACKAGE = re.compile(r"\.\s*package\b", re.IGNORECASE)
# Composer, CocoaPods and Carthage put the packages themselves here, each with its own list.
_INSTALLED = frozenset({"vendor", "Pods", "Carthage"})
_PATTERN = re.compile("|".join(map(fnmatch.translate, (*_NAMES, *_WITH_CONTENT, "*.mod"))))
_GO_REQUIRE = re.compile(r"^require\b", re.MULTILINE)


MESSAGE = "LCC does not support this kind of package list. It did not check the packages in it."


def unsupported_lists(root: Path, exclude: Sequence[str]) -> list[Path]:
    """Each list of packages that no detector of LCC knows."""
    found = find_files(root, lambda name: _PATTERN.match(name) is not None, exclude=exclude, skip=SKIPPED_FOLDERS | _INSTALLED)
    return [path for path in found if _is_list(path)]


def _is_list(path: Path) -> bool:
    if path.suffix == ".mod":
        # LCC reads go.mod, and tools.mod when tools.sum is beside it.
        return path.name != "go.mod" and not path.with_suffix(".sum").is_file() and _GO_REQUIRE.search(_text(path)) is not None
    if path.name == "extensions.xml" and path.parent.name != ".mvn":
        return False
    if path.name in _TABLES:
        return _has_table(_text(path), _TABLES[path.name])
    if path.name == "Package.swift":
        return _SWIFT_PACKAGE.search(_text(path)) is not None
    content = _WITH_CONTENT.get(path.name)
    return content is None or content.search(_text(path)) is not None


def _has_table(text: str, names: frozenset[str]) -> bool:
    """False only for valid JSON where none of the tables holds something, at any depth."""
    found: list[str] = []

    def note(pairs: list[tuple[str, object]]) -> dict[str, object]:
        found.extend(key for key, value in pairs if key in names and value)
        return dict(pairs)

    try:
        return not isinstance(json.loads(text, object_pairs_hook=note), dict) or bool(found)
    except (ValueError, RecursionError):
        return True


def _text(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8-sig", errors="replace")
    except OSError:
        return ""
