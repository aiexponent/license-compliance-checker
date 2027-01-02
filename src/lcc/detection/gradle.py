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
Gradle ecosystem detector implementation.

A build file is code. This detector goes through every ``dependencies`` block
and reads the usual ways to write a dependency. Each call in such a block that
it does not understand is a problem, so that no package is missing in silence.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from lcc.detection.base import Detector
from lcc.detection.code import Code
from lcc.models import Component, ComponentType
from lcc.resolution.assets import NO_REGISTRY_KEY

# Name, version and details.
PackageSpec = tuple[str, str | None, dict[str, Any]]

_PARTS = re.compile(
    r"""//[^\n]*|/\*(?s:.*?)(?:\*/|(?P<open>\Z))"""
    r"""|(?P<string>\"{3}(?s:.*?)(?:\"{3}|\Z)|'{3}(?s:.*?)(?:'{3}|\Z)|"(?:[^"\\\n]|\\.)*+"?|'(?:[^'\\\n]|\\.)*+'?)"""
)
_BLOCK = re.compile(r"\bdependencies\s*+\{")
# The start of a statement: implementation, "implementation", project.dependencies.add and configurations["x"].
_HEAD = re.compile(r"""(?:"[^"\n]*"|'[^'\n]*'|[A-Za-z_][\w.]*)(?:\[[^\]\n]*\])?""")
# A statement that gives a name to something. Its right side can still add a dependency.
_ASSIGNMENT = re.compile(r"(?:(?:val|var|def|final|String)\s+)?[\w.]+(?:\[[^\]\n]*\])?(?:\s*:\s*\w+)?\s*(?:[-+]?=(?![=~])|\bby\b)")
# A project can give any name to a configuration, and each name can add a dependency. So LCC ignores a word
# only in a form that cannot hold one. These are words of the language, and no configuration can have such a name.
_WITH_BODY = frozenset({"if", "else", "for", "while", "when", "try", "catch", "finally"})
_LANGUAGE = frozenset({"println", "print", "assert", "throw", "import"})
# These change how Gradle picks a version, with a block or with one of the methods.
_RULES = frozenset({"components", "modules", "attributesSchema", "artifactTypes", "registerTransform", "configurations", "attributes"})
_RULE_METHODS = frozenset(
    {"all", "configureEach", "named", "getByName", "create", "register", "maybeCreate", "withType", "matching", "withModule", "module", "attribute", "extendsFrom"}
)
# These only find or change a configuration, so a name in their brackets is no dependency.
_LOOKUPS = _RULE_METHODS | {
    "findByName", "getAt", "contains", "containsAll", "plus", "minus", "remove", "removeAll", "addRule", "creating", "registering", "existing",
    "dependencyScope", "resolvable", "consumable",
}  # fmt: skip
# These give a dependency to a configuration, but only directly after one of its lists. "artifacts.add" adds none.
_ADDERS = frozenset({"add", "addAll", "addLater", "addAllLater"})
_DEPENDENCY_LISTS = frozenset({"dependencies", "getDependencies", "dependencyConstraints", "getDependencyConstraints"})
_MODULE = re.compile(r"\s*+project\s*+\(")
_CONFIGURATIONS = re.compile(r"(?<![\w.$])(?:project\.)?configurations(?=\s*+[.\[])")
# The names between two brackets, such as ".get" and ".dependencies.add".
_CHAIN = re.compile(r"(?:[\s?!]*+\.\s*+\w++)*+\s*+(?:<[^<>(){}\n]{0,200}>\s*+)?")
# In this block, "add" gives a dependency to a configuration.
_ADDING_BLOCK = re.compile(r"\b(?:with|default)Dependencies\s*+\{")
_ADD = re.compile(r"(?<![\w$])add(?:All)?(?:Later)?\s*+(?=\()")
# "exclude group: 'g'" and "apply plugin: 'p'".
_SETTING = re.compile(r"""\s*\(?\s*["']?(?:group|module|plugin|from|to)["']?\s*[:=](?!=)""")
_GENERIC = re.compile(r"\s*<[^<>(){}\n]{0,200}>")
_ELSE = re.compile(r"[(\[{]|\belse\b")
# Calls that add a dependency outside a "dependencies" block: helper functions, and the usual names of configurations.
_ELSEWHERE = re.compile(
    r"(?<![\w.$])(?:(?:project\.)?dependencies\.\w+|addProvider|add|force|useTarget|mavenBom"
    r"|\w{0,40}(?:implementation|api|compileOnly|compileOnlyApi|runtimeOnly|compile|runtime|kapt|ksp|annotationProcessor))(?=[ \t]*+[(\"']|[ \t]++\w)",
    re.IGNORECASE,
)
_APPLY = re.compile(r"(?<![\w.$])apply\s*+(?:\(\s*+)?from\s*+[:=]")
_TEXT = re.compile(r"""\s*(?:"{3}([^"\n]*)"{3}|'{3}([^'\n]*)'{3}|"([^"\n]*)"|'([^'\n]*)')\s*""")
_MAP_ENTRY = re.compile(r"""\s*["']?(\w+)["']?\s*[:=](?!=)\s*""")
_CALL = re.compile(r"\s*([A-Za-z_][\w.]*)\s*\(")
# A name that the project gives to a package: libs.androidx.core, deps.agpl, Deps.agplThing and rootProject.ext.x.
_NAMED = re.compile(r"\s*([A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*|\[[^\[\]\n]{1,100}\])+)(?:\(\))?\s*")
# Ends of a catalog name that are code, not a name.
_CATALOG_CALLS = frozenset({"get", "asProvider", "map", "orNull"})
# These stand for the package in their argument.
_WRAPPERS = frozenset({"platform", "enforcedPlatform", "testFixtures", "create", "variantOf", "listOf", "setOf", "arrayOf", "dependency"})
# Parts of Gradle itself, and other modules of the project.
_OWN = frozenset({"project", "gradleApi", "localGroovy", "gradleTestKit", "gradleKotlinDsl"})
_MAX_DEPTH = 20
_WORD = re.compile(r"\w+")
_OPENING = re.compile(r"[(\[{]")
_LOOP = re.compile(r"\.\s{0,20}(?:each|forEach|all|configureEach|invoke)\s{0,20}\Z")


class GradleDetector(Detector):
    """
    Detects Gradle components by reading every .gradle and .gradle.kts file, and the lockfiles.
    """

    def __init__(self) -> None:
        super().__init__(name="gradle")

    def supports(self, project_root: Path) -> bool:
        return bool(self.find(project_root, "*.gradle", "*.gradle.kts", "*.lockfile"))

    def discover(self, project_root: Path) -> Sequence[Component]:
        components: dict[tuple[str, str], Component] = {}
        # Names in a build file are direct dependencies.
        direct: set[str] = set()

        def add(path: Path, name: str, version: str | None, metadata: dict[str, Any]) -> None:
            key = (name, version or "*")
            if key not in components:
                components[key] = Component(
                    type=ComponentType.GRADLE,
                    name=name,
                    version=version or "*",
                    path=path,
                    metadata={"sources": [], "project_root": str(project_root)},
                )
            if metadata.get("catalog"):
                components[key].metadata[NO_REGISTRY_KEY] = True
            source = path.relative_to(project_root).as_posix()
            components[key].metadata["sources"].append({"source": source, **metadata, "project_root": str(project_root)})

        for path in self.find(project_root, "*.gradle", "*.gradle.kts"):
            for name, version, metadata in _BuildFile(self, path).dependencies():
                add(path, name, version, metadata)
                direct.add(name)

        for path in self.find(project_root, "*.lockfile"):
            for name, version, configurations in _locked(self.read_text(path) or ""):
                add(path, name, version, {"metadata": configurations} if configurations else {})

        for component in components.values():
            in_lock = {str(item["source"]).endswith(".lockfile") for item in component.metadata["sources"]}
            is_direct = component.name in direct
            component.metadata["is_direct"] = is_direct
            component.metadata["dependency_depth"] = 0 if is_direct else 1
            component.metadata["parent_packages"] = []
            component.metadata["dependency_source"] = "both" if len(in_lock) == 2 else "lockfile" if True in in_lock else "manifest"

        return list(components.values())


class _BuildFile:
    """One .gradle or .gradle.kts file."""

    def __init__(self, detector: GradleDetector, path: Path) -> None:
        self.detector = detector
        self.path = path
        self.code = detector.read_code(path, _PARTS)
        # Where the calls start that were read as part of a block.
        self.seen: set[int] = set()

    def dependencies(self) -> Iterator[PackageSpec]:
        code = self.code
        for block in _BLOCK.finditer(code.bare):
            if block.end() not in self.seen:
                yield from self._block(block.end(), code.closing(block.end() - 1))
        for call, end in code.calls(_ELSEWHERE):
            for start, last in _branches(code, call.start(), end) if call.start() not in self.seen else ():
                found = self._call(start, last)
                if "dependencies." in call[0]:
                    if found is None:
                        self._report(start, last)
                    yield from found or ()
                else:
                    # It can be a call of something else, so only a clear dependency counts here.
                    yield from (item for item in found or () if ":" in item[0] or "libs" in item[0].partition(".")[0].lower())
        for call, end in code.calls(_CONFIGURATIONS):
            if call.start() not in self.seen and self._adds(call.end(), end):
                self._report(call.start(), end)
        done = 0
        for block in _ADDING_BLOCK.finditer(code.bare):
            if block.end() <= done:
                # It is inside a block that was read.
                continue
            done = code.closing(block.end() - 1)
            for call in _ADD.finditer(code.bare, block.end(), done):
                end = code.closing(call.end())
                given = code.bare[call.end() + 1 : end]
                # The loop above reads a plain "add" with a clear name, and each "dependencies.create".
                is_read = "dependencies." in given or (code.bare[call.start() - 1] != "." and ('"' in given or "libs" in given))
                if given.strip() and not is_read and not self._is_module(call.end() + 1, end):
                    self._report(call.start(), end + 1)
        for call, end in code.calls(_APPLY):
            # LCC reads every .gradle file of the project, but not one from a URL or with another name.
            place = code.text[call.end() : end]
            if "://" in place or ".gradle" not in place:
                self._report(call.start(), end)

    def _report(self, start: int, end: int) -> None:
        self.detector.report_line(self.path, self.code.line(start), self.code.text[start:end])

    def _block(self, start: int, end: int) -> Iterator[PackageSpec]:
        """Every statement between two braces."""
        code = self.code
        blocks = [(start, end, 0)]
        while blocks:
            start, end, depth = blocks.pop()
            if depth > _MAX_DEPTH and code.bare[start:end].strip():
                self._report(start, end)
                continue
            self.seen.add(start)
            last = start
            while (start := code.skip_blanks(start, end)) < end:
                if code.bare[start] in ";)]},":
                    start += 1
                    continue
                if start >= last:
                    # After a "return" the statement has the same end, so it is not looked for again.
                    last = max(code.end_of_statement(start, end), start + 1)
                head = _HEAD.match(code.text, start, last)
                # A name between quotes is always the name of a configuration.
                name = head[0] if head else ""
                after = code.skip_blanks(head.end(), last) if head else last
                if name == "return":
                    # "return api('g:a:1')"
                    start = after
                    continue
                self.seen.add(start)
                assignment = _ASSIGNMENT.match(code.bare, start, last)
                if assignment:
                    # "def added = special('g:a:1')". The right side is also looked at with the calls outside a block.
                    place = code.skip_blanks(assignment.end(), last)
                    self.seen.discard(place)
                    found = self._call(place, last)
                    clear = [item for item in found or () if ":" in item[0]]
                    if _ELSEWHERE.match(code.bare, place, last) and (found is None or found and not clear and "libs" not in code.bare[place:last]):
                        # "val added = implementation(Deps.a)"
                        self._report(start, last)
                    self.seen |= {place} if clear else set()
                    yield from clear
                elif self._is_harmless(name, after, last):
                    pass
                elif name in _WITH_BODY or _has_block(code, name, after, last):
                    blocks += [(*place, depth + 1) for place in _inner(code, start, last)]
                elif _is_loop(code, start, last):
                    self.seen.discard(start)
                    blocks += [(*place, depth + 1) for place in _inner(code, start, last)]
                else:
                    for branch in _branches(code, start, last):
                        found = self._call(*branch)
                        if found is None:
                            self._report(*branch)
                        yield from found or ()
                start = last

    def _is_harmless(self, name: str, start: int, end: int) -> bool:
        """True for a statement that cannot add a dependency. ``start`` is the place after its first word.

        The calls inside its block are still looked at, with the calls outside a block.
        """
        bare = self.code.bare
        word, _, method = name.partition(".")
        if name in _LANGUAGE or (word == "logger" and method):
            return True
        if name in {"exclude", "apply"}:
            return _SETTING.match(self.code.text, start, end) is not None
        if word not in _RULES:
            return False
        generic = _GENERIC.match(bare, start, end)
        start = self.code.skip_blanks(generic.end() if generic else start, end)
        if start == end or bare.startswith("{", start):
            return True
        if name != "registerTransform" and method.rpartition(".")[2] not in _RULE_METHODS:
            # "configurations.special('g:a:1')" adds a dependency.
            return False
        if not bare.startswith("(", start):
            return name != "registerTransform"
        rest = self.code.skip_blanks(min(self.code.closing(start) + 1, end), end)
        if name == "registerTransform" and '"' in bare[start:rest]:
            return False
        # "configurations.named('special')('g:a:1')" adds one too.
        return rest == end or bare.startswith("{", rest) or (bare.startswith(".", rest) and '"' not in bare[rest:end] and "libs" not in bare[rest:end] and not self._adds(start, end))

    def _adds(self, start: int, end: int) -> bool:
        """True when a call after ``configurations`` can add a dependency: ``.special(x)``, ``.get()(x)`` and ``.dependencies.add(x)``."""
        bare = self.code.bare
        position = start
        before = ""
        while (chain := _CHAIN.match(bare, position, end)) and bare.startswith(("(", "[", "{"), chain.end()) and chain.end() < end:
            closing = min(self.code.closing(chain.end()), end)
            given = bare[chain.end() + 1 : closing] if bare[chain.end()] == "(" else ""
            names = "".join(re.findall(r"[.\w]", chain[0].partition("<")[0])).split(".")[1:]
            # "dependencies.create" is read with the calls outside a block.
            if given.strip() and "dependencies." not in given and not self._is_module(chain.end() + 1, closing):
                is_first = position == start
                if not names:
                    is_adding = not is_first
                elif names[-1] in _ADDERS and not (is_first and len(names) == 1):
                    is_adding = (names[-2] if len(names) > 1 else before) in _DEPENDENCY_LISTS
                else:
                    is_adding = names[-1] == "invoke" or (is_first and len(names) == 1 and names[0] not in _LOOKUPS)
                if is_adding:
                    return True
            before = names[-1] if names else ""
            position = closing + 1
        return False

    def _is_module(self, start: int, end: int) -> bool:
        """True when ``project(":core")`` is the only argument. It is a part of the project, and no package."""
        call = _MODULE.match(self.code.bare, start, end)
        closing = self.code.closing(call.end() - 1) if call else end
        return closing < end and not self.code.bare[closing + 1 : end].strip()

    def _call(self, start: int, end: int) -> list[PackageSpec] | None:
        """The packages of ``implementation("g:a:1")`` and the like. None when LCC does not understand it."""
        code = self.code
        head = _HEAD.match(code.text, start, end)
        if head is None:
            return None
        name = head[0].strip("\"'")
        first = code.skip_blanks(head.end(), end)
        closing = min(code.closing(first), end) if code.bare.startswith("(", first) else first
        if closing > first and not code.bare.startswith((".", "+", ","), code.skip_blanks(closing + 1, end)):
            places = code.split(first + 1, closing)
            last = closing + 1
        else:
            last = _before_closure(code, first, end)
            places = code.split(first, last)
        # Only the block of the dependency can follow.
        rest = code.skip_blanks(last, end)
        rest = code.skip_blanks(code.closing(rest) + 1, end) if code.bare.startswith("{", rest) else rest
        if rest < end:
            return None
        if name.rpartition(".")[2] in {"add", "addProvider"} and len(places) > 1:
            # The first argument is the name of the configuration.
            configuration = _TEXT.match(code.text, *places[0]) if places else None
            name, places = _plain(configuration) if configuration else name, places[1:]
        found = self._packages(places, 0)
        return None if found is None else [(item, version, {"configuration": name, **metadata}) for item, version, metadata in found]

    def _packages(self, places: list[tuple[int, int]], depth: int) -> list[PackageSpec] | None:
        """The packages in the arguments of a call. None when one of them is something else."""
        code = self.code
        places = [place for place in places if not code.bare.startswith("{", place[0])]
        if not places or depth > _MAX_DEPTH:
            return None
        entries = self._entries(places)
        if "name" in entries:
            # group: 'g', name: 'a', version: '1'. A value that is code leaves only the version open.
            if not entries.get("group") or not entries["name"]:
                return None
            details = {key: value for key, value in entries.items() if value and key not in {"group", "name", "version"}}
            return [(f"{entries['group']}:{entries['name']}", entries.get("version") or None, details)]
        texts = [_TEXT.fullmatch(code.text, *place) for place in places]
        words = [_plain(text) for text in texts if text]
        if len(places) in (2, 3) and len(words) == len(places) and not any(":" in word for word in words):
            # implementation("g", "a", "1")
            return [(f"{words[0]}:{words[1]}", words[2] if len(words) == 3 else None, {})]
        found: list[PackageSpec] = []
        for place in places:
            packages = self._package(*place, depth)
            if packages is None:
                return None
            found += packages
        return found

    def _entries(self, places: list[tuple[int, int]]) -> dict[str, str]:
        """``group: 'g'`` and ``group = "g"`` as a map. A value that is not plain text is empty."""
        entries = {}
        for start, end in places:
            key = _MAP_ENTRY.match(self.code.text, start, end)
            if key:
                value = _TEXT.fullmatch(self.code.text, key.end(), end)
                entries[key[1]] = _plain(value) if value else ""
        return entries

    def _package(self, start: int, end: int, depth: int) -> list[PackageSpec] | None:
        """The packages of one argument."""
        code = self.code
        end = _before_closure(code, start, end)
        text = _TEXT.match(code.text, start, end)
        if text:
            # "g:a:" + version
            is_whole = text.end() == end
            parts = _plain(text).split(":")
            if len(parts) < (2 if is_whole else 3) or not parts[0].strip() or not parts[1].strip() or not is_whole and not code.bare.startswith("+", text.end()):
                return None
            version = parts[2].partition("@")[0] if len(parts) > 2 and is_whole else None
            return [(f"{parts[0]}:{parts[1]}", version or None, {"classifier": parts[3]} if len(parts) > 3 else {})]
        if code.bare.startswith(("[", "("), start) and code.closing(start) == end - 1:
            return self._packages(code.split(start + 1, end - 1), depth + 1)
        name = _NAMED.fullmatch(code.text, start, end)
        if name:
            word = name[1]
            if word.split(".")[0] == "projects":
                return []
            parts = word.split(".")
            while len(parts) > 1 and parts[-1] in _CATALOG_CALLS:
                parts.pop()
            # Another file says which package it is. LCC does not read that file yet.
            return [(".".join(parts), None, {"catalog": True})]
        call = _CALL.match(code.text, start, end)
        if call is None:
            return None
        function = call[1].rpartition(".")[2]
        closing = code.closing(call.end() - 1)
        places = code.split(call.end(), min(closing, end))
        if function in {"kotlin", "embeddedKotlin"}:
            words = [_TEXT.fullmatch(code.text, *place) for place in places]
            if not words or not words[0]:
                return None
            return [(f"org.jetbrains.kotlin:kotlin-{_plain(words[0])}", _plain(words[1]) if len(words) > 1 and words[1] else None, {})]
        if function in {"files", "fileTree"}:
            # A file of the project. Nothing says which package it is.
            return [(" ".join(code.text[start : closing + 1].split())[:200], None, {"catalog": True})]
        if code.bare[closing + 1 : end].strip():
            return None
        if function in _OWN:
            return []
        return self._packages(places, depth + 1) if function in _WRAPPERS else None


def _plain(text: re.Match[str]) -> str:
    return next((group for group in text.groups() if group is not None), "")


def _is_loop(code: Code, start: int, end: int) -> bool:
    """True for ``list.each { ... }`` and ``listOf(...).forEach { ... }``, but not for a loop inside the block of a dependency."""
    while bracket := _OPENING.search(code.bare, start, end):
        if bracket[0] == "{":
            return _LOOP.search(code.bare[max(start, bracket.start() - 60) : bracket.start()]) is not None
        start = code.closing(bracket.start()) + 1
    return False


def _branches(code: Code, start: int, end: int) -> list[tuple[int, int]]:
    """The two calls in ``api('g:a:1') else api('g:b:1')``, after an ``if`` without braces."""
    found = []
    position = start
    while match := _ELSE.search(code.bare, position, end):
        position = match.end()
        if match[0] == "else":
            found.append((start, match.start()))
            start = code.skip_blanks(position, end)
        else:
            position = code.closing(match.start()) + 1
    return [place for place in (*found, (start, end)) if place[0] < place[1]]


def _has_block(code: Code, name: str, start: int, end: int) -> bool:
    """True for ``constraints { ... }`` and ``with(x) { ... }``. In ``run('g:a:1') { ... }`` the name is a configuration."""
    if name == "with" and code.bare.startswith("(", start) and '"' not in code.bare[start : code.closing(start)]:
        start = code.skip_blanks(code.closing(start) + 1, end)
    return bool(name) and start < end and code.bare.startswith("{", start)


def _inner(code: Code, start: int, end: int) -> list[tuple[int, int]]:
    """The places inside a statement that hold other statements."""
    word = _WORD.match(code.bare, start, end)
    if word and word[0] in _WITH_BODY:
        # "if (x) call()" and "if (x) { ... } else call()"
        body = code.skip_blanks(word.end(), end)
        if code.bare.startswith("(", body):
            body = code.skip_blanks(min(code.closing(body) + 1, end), end)
        if not code.bare.startswith("{", body):
            return [(body, end)]
        closing = min(code.closing(body), end)
        return [(body + 1, closing), (min(closing + 1, end), end)]
    found = []
    while (place := code.bare.find("{", start, end)) >= 0:
        start = min(code.closing(place), end)
        found.append((place + 1, start))
    return found


def _before_closure(code: Code, start: int, end: int) -> int:
    """The end of the arguments: before ``{ exclude(...) }``, and without blanks."""
    position = start
    while position < end:
        bracket = _OPENING.search(code.bare, position, end)
        if bracket is None:
            break
        if bracket[0] == "{":
            end = bracket.start()
            break
        position = code.closing(bracket.start()) + 1
    return start + len(code.bare[start:end].rstrip()) if code.bare[start:end].strip() else end


def _locked(text: str) -> Iterator[tuple[str, str, str]]:
    """Lines such as ``junit:junit:4.13.2=testCompileClasspath``."""
    for line in text.splitlines():
        coordinates, _, configurations = line.strip().partition("=")
        parts = coordinates.split(":")
        if not line.startswith("#") and len(parts) >= 3:
            yield f"{parts[0]}:{parts[1]}", parts[2], configurations
