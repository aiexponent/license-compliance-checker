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
Ruby/Bundler ecosystem detector implementation.

A Gemfile is code. This detector reads the usual ways to name a gem, and says so for the rest.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

from lcc.detection.base import LONGEST_PATH, Detector, dependency_depths
from lcc.detection.code import Code
from lcc.models import Component, ComponentType

RequirementSpec = tuple[str, str | None, dict[str, Any]]

# Where upper and lower case are the same, Bundler also finds "gemfile".
_GEMFILES = ("Gemfile", "gemfile", "gems.rb", "*.gemfile")
_LOCKS = ("Gemfile.lock", "gemfile.lock", "gems.locked", "*.gemfile.lock")
_PARTS = re.compile(
    r"""(?ms:^=begin\b.*?(?:^=end\b|(?P<open>\Z)))"""
    r"""|(?P<string>"(?:[^"\\\n]|\\.)*+"?|'(?:[^'\\\n]|\\.)*+'?|%[qQwWiI](?:<[^>\n]*>?|\([^)\n]*\)?|\[[^\]\n]*\]?|\{[^}\n]*\}?))"""
    r"""|\#[^\n]*"""
)
# A name between quotes. Code can be inside one: "gem-#{name}".
_NAME = re.compile(r"""\s*(?:"([^"#\n]+)"|'([^'\n]+)'|%[qQ][<({\[]([^>)}\]#\n]+)[>)}\]])(?!\s*[+%*])""")
_GEM = re.compile(r"(?<![\w.:@$'-])(?:(?:gem|plugin)(?=[ \t(])|(?:public_|__)?send(?:__)?(?=[ \t(]+:(?:gem|plugin)\b))")
# These bring in gems from other files, or from code that LCC does not run.
_OTHER_CODE = re.compile(r"(?<![\w:@$'-])(?:eval_gemfile|instance_eval|eval)(?=[ \t(])")
_GEMSPEC = re.compile(r"(?<![\w.:@$'-])gemspec(?![\w.:?!]|\s*=)")
_NEEDS = re.compile(
    r"\.\s*(?:(?:add_(?:runtime_|development_)?dependency|dependencies)\b|(?:public_|__)?send(?:__)?(?=[ \t(]+:(?:add_\w*)?dependenc))"
)
_PATH = re.compile(r"""\bpath(?:\s*=>|:)\s*["']([^"'\n]+)["']""")


class RubyDetector(Detector):
    """
    Detects Ruby gems from Gemfile, Gemfile.lock and .gemspec files in every folder.
    """

    def __init__(self) -> None:
        super().__init__(name="ruby")

    def supports(self, project_root: Path) -> bool:
        """Check if project has Ruby manifests."""
        return bool(self._find(project_root, *_GEMFILES, *_LOCKS, "*.gemspec"))

    def _find(self, project_root: Path, *names: str) -> list[Path]:
        """Bundler installs gems in vendor/bundle. Their own manifests are not part of the project."""
        return [path for path in self.find(project_root, *names) if "vendor/bundle/" not in path.relative_to(project_root).as_posix()]

    def discover(self, project_root: Path) -> Sequence[Component]:
        """Discover Ruby gems from every folder."""
        components: dict[tuple[str, str], Component] = {}

        def register(path: Path, name: str, version: str | None, metadata: dict[str, Any]) -> Component:
            key = (name, version or "*")
            if key not in components:
                components[key] = Component(
                    type=ComponentType.RUBY, name=name, version=version or "*", metadata={"sources": [], "project_root": str(project_root)}
                )
            source = path.relative_to(project_root).as_posix()
            components[key].metadata["sources"].append({"source": source, "project_root": str(project_root), **metadata})
            return components[key]

        # Folder and name of a gem -> the version that the lockfile has for it.
        locked: dict[tuple[Path, str], str] = {}
        graph: dict[str, list[str]] = {}
        for path in self._find(project_root, *_LOCKS):
            text = self.read_text(path, errors="replace") or ""
            gems = list(self._parse_gemfile_lock(text))
            if not gems and re.search(r"^ {4,}\S", text, re.MULTILINE):
                self.report_problem(path, "LCC finds no gem in it")
            for name, version, metadata in gems:
                locked.setdefault((path.parent, name), str(version))
                register(path, name, version, metadata)
            graph.update(self._build_gemfile_lock_dependency_graph(text))

        direct: set[str] = set()
        for path in self._find(project_root, *_GEMFILES, "*.gemspec"):
            code = self.read_code(path, _PARTS)
            for name, version, metadata in self._gems(path, code, _NEEDS if path.suffix == ".gemspec" else _GEM):
                # An exact version that is not the locked one is another package.
                register(path, name, version or locked.get((path.parent, name)), metadata)
                direct.add(name)
            if path.suffix != ".gemspec":
                self._check_other_sources(project_root, path, code)

        depths, parents = dependency_depths(direct, graph) if graph else ({}, {})
        for component in components.values():
            in_lock = {str(item["source"]).endswith((".lock", ".locked")) for item in component.metadata["sources"]}
            is_direct = component.name in direct
            component.metadata["is_direct"] = is_direct
            component.metadata["dependency_depth"] = depths.get(component.name, 0 if is_direct else 1)
            component.metadata["parent_packages"] = parents.get(component.name, [])
            component.metadata["dependency_source"] = "both" if len(in_lock) == 2 else "lockfile" if True in in_lock else "manifest"
        return list(components.values())

    # -------------------------
    # Gemfile and .gemspec
    # -------------------------

    def _gems(self, path: Path, code: Code, calls: re.Pattern[str]) -> Iterator[RequirementSpec]:
        """Every gem that is named in plain text. The other calls are problems."""
        for call, end in code.calls(calls):
            start = code.skip_blanks(call.end(), end)
            if code.bare.startswith("(", start):
                start, end = start + 1, code.closing(start)
            name = _NAME.match(code.text, start, end)
            if name is None:
                self.report_line(path, code.line(call.start()), code.text[call.start() : end])
            else:
                yield self._requirement(name[1] or name[2] or name[3], " ".join(code.text[name.end() : end].split()))

    def _check_other_sources(self, root: Path, path: Path, code: Code) -> None:
        for call, end in code.calls(_OTHER_CODE):
            self.report_line(path, code.line(call.start()), code.text[call.start() : end])
        for call, end in code.calls(_GEMSPEC):
            place = _PATH.search(code.text, call.end(), end)
            name = place[1] if place else "."
            folder = Path(os.path.normpath(path.parent / name[:LONGEST_PATH]))
            is_below = len(name) <= LONGEST_PATH and (folder == root or root in folder.parents)
            # LCC reads every .gemspec file below the scanned folder.
            if not is_below or not os.path.isdir(folder) or not any(folder.glob("*.gemspec")):
                self.report_line(path, code.line(call.start()), "gemspec, but LCC finds no .gemspec file for it")

    def _requirement(self, name: str, rest: str) -> RequirementSpec:
        """The version and the options after the name of a gem."""
        metadata: dict[str, Any] = {}
        constraints = re.findall(r"['\"]([~>=<!\s0-9.]+)['\"]", rest)
        version = next((item.strip() for item in constraints if re.fullmatch(r"[0-9.]+", item.strip())), None)
        if constraints:
            metadata["constraints"] = constraints
        group = re.search(r"group:\s*(?::(\w+)|\[([^\]]+)\])", rest)
        if group and group[1]:
            metadata["group"] = group[1]
        elif group:
            metadata["groups"] = [item.strip().strip(":") for item in group[2].split(",")]
        if re.search(r"require:\s*['\"]?false", rest):
            metadata["require"] = False
        for key in ("git", "branch", "tag"):
            value = re.search(rf"\b{key}:\s*['\"]([^'\"]+)['\"]", rest)
            if value:
                metadata[key] = value[1]
        return name, version, metadata

    # -------------------------
    # Dependency depth helpers
    # -------------------------

    def _build_gemfile_lock_dependency_graph(self, content: str) -> dict[str, list[str]]:
        """Build a dependency graph from Gemfile.lock specs section.

        Parses the indentation-based structure where:
        - 4-space indent = gem definition (parent)
        - 6-space indent = dependency of the gem above (child)

        Returns a mapping of gem name -> list of dependency names.
        """
        graph: dict[str, list[str]] = {}
        in_specs = False
        current_gem: str | None = None

        for line in content.splitlines():
            line_stripped = line.rstrip()

            if line_stripped == "  specs:":
                in_specs = True
                current_gem = None
                continue

            if in_specs and line and not line.startswith(" "):
                in_specs = False
                current_gem = None
                continue

            if not in_specs:
                continue

            # Gem definition at 4-space indent: "    gem-name (version)"
            if line.startswith("    ") and not line.startswith("      "):
                match = re.match(r"    ([a-zA-Z0-9_.-]+)\s+\(([^)]+)\)", line_stripped)
                if match:
                    current_gem = match.group(1)
                    graph.setdefault(current_gem, [])
            # Dependency at 6+ space indent: "      dep-name (constraint)"
            elif line.startswith("      ") and current_gem:
                match = re.match(r"\s+([a-zA-Z0-9_.-]+)", line_stripped)
                if match:
                    dep_name = match.group(1)
                    graph.setdefault(current_gem, []).append(dep_name)

        return graph

    def _parse_gemfile_lock(self, content: str) -> Iterable[RequirementSpec]:
        """Parse Gemfile.lock for exact gem versions."""
        results: list[RequirementSpec] = []

        # Gemfile.lock structure:
        # GEM
        #   remote: https://rubygems.org/
        #   specs:
        #     gem-name (version)
        #       dependency (>= version)

        in_specs = False
        for line in content.splitlines():
            line_stripped = line.rstrip()

            # Check if we're entering the specs section
            if line_stripped == "  specs:":
                in_specs = True
                continue

            # Exit specs section when we hit a new top-level section
            if in_specs and line and not line.startswith(" "):
                in_specs = False
                continue

            if not in_specs:
                continue

            # Parse gem entry: "    gem-name (version)"
            # Specs are indented with 4 spaces, dependencies with 6+
            if line.startswith("    ") and not line.startswith("      "):
                match = re.match(r"    ([a-zA-Z0-9_.-]+)\s+\(([^)]+)\)", line_stripped)
                if match:
                    name, version = match.groups()
                    results.append((name, version, {"locked": True}))

        return results
