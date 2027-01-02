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
JavaScript ecosystem detector implementation.

Three kinds of components come out of it: a package of the scanned project, a
package from a registry, and a package that no registry has under that name
(a local path, git, a URL or an alias). Only the second kind is looked up.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from lcc.detection.base import Detector, dependency_depths
from lcc.models import Component, ComponentType
from lcc.resolution.assets import NO_REGISTRY_KEY, PROJECT_KEY
from lcc.resolution.filesystem import DECLARED_KEY
from lcc.resolution.registries import all_of, npm_licenses

_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Build output can hold copies of a manifest.
_OUTPUT_FOLDERS = ("dist", "build", "coverage")
_EXACT = re.compile(r"[=v\s]*(\d+\.\d+\.\d+(?:-[\w.-]+)?)(?:\+[\w.-]+)?")
_ANY = frozenset({"", "*", "x", "X", "latest"})
# A range or a tag, such as "^1.2 || >=3 <4" and "next". Everything else is an address, a path or an alias.
_RANGE = re.compile(r"[\w*~^<>=|+-][\w.*~^<>=|+\s-]*")
# A longer text is no range and no path.
_LONGEST = 1000
_MOST_PATTERNS = 1000
# The inner braces of a pattern such as "packages/{a,b}".
_BRACES = re.compile(r"\{([^{},]*+(?:,[^{},]*+)++)\}")
# The path of a folder in package-lock.json. No system has longer ones.
_LONGEST_PLACE = 4096
_ARCHIVE = (".tgz", ".tar.gz", ".tar")
_LOCAL = re.compile(r"(?:workspace|link|file|portal):|\.{0,2}/|~/|[a-zA-Z]:\\")
# The name that JSR packages have for npm. The npm registry does not have them.
_JSR = "@jsr/"
# Another name, a catalog and a patch. The lockfile says which package of the registry it is.
_NAMED = ("npm:", "catalog:", "patch:")
# The package at the end of a key in "overrides", such as "foo", "foo@^1", "a>foo" and "**/foo".
_OVERRIDE = re.compile(r"(?:.*[>/])?((?<![^/>])@[^/>@]+/[^/>@]+|[^/>@]+)(?:@[^>]*)?")
_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
# Lists that LCC does not read yet.
_UNREAD = ("bun.lock", "bun.lockb", "deno.json", "deno.jsonc", "deno.lock", "package.yaml", "package.json5")


@dataclass
class _Locked:
    """One package that a lockfile pins."""

    name: str
    version: str | None
    metadata: dict[str, Any]
    is_registry: bool = True
    # The folder that the entry points at, when it is a package on disk.
    folder: Path | None = None


@dataclass
class _Lock:
    """What one lockfile says."""

    path: Path
    packages: list[_Locked] = field(default_factory=list)
    # Folder (None for all), name and range as in package.json -> the package that it stands for.
    ranges: dict[tuple[Path | None, str, str], _Locked] = field(default_factory=dict)
    # Version 1 of package-lock.json does not record the ranges. This is name -> package of its own folder.
    top: dict[str, _Locked] = field(default_factory=dict)
    direct: set[str] = field(default_factory=set)
    children: dict[str, list[str]] = field(default_factory=dict)

    def find(self, folder: Path, name: str, spec: str) -> _Locked | None:
        if folder != self.path.parent and self.path.parent not in folder.parents:
            return None
        package = self.top.get(name) if folder == self.path.parent else None
        if package and package.version and (fits(spec, package.version) or spec.startswith(f"npm:{package.name}@")):
            return package
        # Yarn writes "npm:" before every range.
        spec = spec.removeprefix("npm:")
        return self.ranges.get((folder, name, spec)) or self.ranges.get((None, name, spec))

    def note_range(self, folder: Path | None, name: str, spec: str, package: _Locked) -> None:
        self.ranges[(folder, name, spec.removeprefix("npm:"))] = package


class _Workspace:
    """A folder whose packages get each other from disk, and the patterns for the folders of those packages."""

    def __init__(self, top: Path, patterns: list[str]) -> None:
        self.top = top
        self.patterns = patterns
        self._members: dict[Path, bool] = {}

    def links(self, folder: Path, target: Path) -> bool:
        """True when the package in ``folder`` gets the one in ``target`` from disk. The package at the top is not such a target."""
        return folder != target and self._has(target) and (folder == self.top or self._has(folder))

    def _has(self, folder: Path) -> bool:
        if folder not in self._members:
            parts = folder.relative_to(self.top).parts if self.top in folder.parents else ()
            is_member = False
            for pattern in self.patterns if parts else ():
                if is_member is pattern.startswith("!") and _matches(pattern.removeprefix("!"), parts):
                    is_member = not is_member
            self._members[folder] = is_member
        return self._members[folder]


def _workspace_patterns(data: dict[str, Any], settings: dict[str, Any]) -> list[str]:
    """``workspaces`` in package.json. pnpm has its own list, and uses it for a plain range only when a setting says so.

    The list in lerna.json does not count, because Lerna itself does not link packages. The same setting in .npmrc
    does not count, because pnpm 11 does not read it there.
    """
    found = data.get("workspaces")
    found = found.get("packages") if isinstance(found, dict) else found
    if str(settings.get("linkWorkspacePackages", ""))[:10].lower() in {"true", "deep"}:
        found = settings.get("packages")
    return _without_braces([item for item in found if isinstance(item, str) and len(item) <= _LONGEST]) if isinstance(found, list) else []


def _without_braces(patterns: list[str]) -> list[str]:
    """``packages/{a,b}`` as ``packages/a`` and ``packages/b``. No pattern at all when there are too many, so each package is looked up."""
    found: list[str] = []
    rest = patterns[::-1]
    while rest:
        pattern = rest.pop()
        braces = _BRACES.search(pattern)
        if braces:
            rest += [pattern[: braces.start()] + word + pattern[braces.end() :] for word in reversed(braces[1].split(","))]
        else:
            found.append(pattern)
        if len(found) + len(rest) > _MOST_PATTERNS:
            return []
    return found


def _matches(pattern: str, parts: Sequence[str]) -> bool:
    """True when a pattern such as ``packages/*`` or ``libs/**`` names the folder."""
    places = {0}
    for word in pattern.removeprefix("./").strip("/").split("/"):
        if word == "**":
            places = set(range(min(places), len(parts) + 1))
        else:
            places = {place + 1 for place in places if place < len(parts) and fnmatch.fnmatchcase(parts[place], word)}
        if not places:
            return False
    return len(parts) in places


class JavaScriptDetector(Detector):
    """
    Detects npm, Yarn, and pnpm dependencies.
    """

    def __init__(self) -> None:
        super().__init__(name="javascript")

    def supports(self, project_root: Path) -> bool:
        return bool(self.find(project_root, "package.json", *_LOCKFILES, *_UNREAD))

    def discover(self, project_root: Path) -> Sequence[Component]:
        components: dict[tuple[str, str, str], Component] = {}

        def add(kind: str, name: str, version: str, source: dict[str, Any], place: str = "") -> Component:
            key = (kind, place or name, version)
            if key not in components:
                components[key] = Component(
                    type=ComponentType.JAVASCRIPT, name=name, version=version, metadata={"sources": [], "project_root": str(project_root)}
                )
                if kind == "local":
                    components[key].metadata[NO_REGISTRY_KEY] = True
            components[key].metadata["sources"].append({**source, "project_root": str(project_root)})
            return components[key]

        manifests: dict[Path, dict[str, Any]] = {}
        for path in self.find(project_root, "package.json", skip=_OUTPUT_FOLDERS):
            data = self.read_json(path)
            if data is not None:
                manifests[path.parent] = data

        self.report_unread_files(project_root, *_UNREAD, read=set(manifests), skip=_OUTPUT_FOLDERS)
        for path in self.find(project_root, "package.json"):
            if path.parent not in manifests and not set(_OUTPUT_FOLDERS).isdisjoint(path.relative_to(project_root).parts[:-1]):
                self.coverage_warnings.append(f"{path.relative_to(project_root).as_posix()}: LCC does not read packages in a folder for build output.")
        settings = self._read_settings(project_root)
        catalogs = _catalogs(manifests, settings)
        workspaces = [_Workspace(folder, patterns) for folder in {**manifests, **settings} if (patterns := _workspace_patterns(manifests.get(folder, {}), settings.get(folder, {})))]

        # The packages of the project come first, because others can point at them.
        own: dict[Path, Component] = {}
        for folder, data in manifests.items():
            if isinstance(data.get("name"), str) and data["name"]:
                own[folder] = self._project_package(project_root, folder, data, add)

        locks = [lock for path in self.find(project_root, *_LOCKFILES, skip=_OUTPUT_FOLDERS) if (lock := self._read_lock(path))]
        from_registry: set[str] = set()
        for lock in locks:
            for package in lock.packages:
                if package.folder is not None and (package.folder in manifests or self._is_excluded(package.folder, project_root)):
                    continue
                from_registry |= {package.name} if package.is_registry else set()
                source = {"source": lock.path.relative_to(project_root).as_posix(), **package.metadata}
                add("registry" if package.is_registry else "local", package.name, package.version or "*", source)

        direct = {name for lock in locks for name in lock.direct}
        for folder, data in manifests.items():
            tables = [(section, self.read_table(folder / "package.json", data, section)) for section in _SECTIONS]
            # A lockfile already has the result of the overrides.
            if not any(folder == lock.path.parent or lock.path.parent in folder.parents for lock in locks):
                tables += [("overrides", {name: spec}) for name, spec in _overrides(data, settings.get(folder, {}))]
            tables.append(("configDependencies", _config_dependencies(data, settings.get(folder, {}))))
            for section, table in tables:
                for name, value in table.items():
                    direct.add(name)
                    spec = value.get("version") if isinstance(value, dict) else value
                    if not isinstance(spec, str):
                        self.report_problem(folder / "package.json", f'the version of "{name[:100]}" in "{section}" is not a text')
                        spec = "an unknown version"
                    spec = " ".join(spec.split())
                    source = {"source": (folder / "package.json").relative_to(project_root).as_posix(), "section": section, "specifier": spec}
                    locked = next((found for lock in locks if (found := lock.find(folder, name, spec))), None)
                    target = own.get(locked.folder) if locked and locked.folder else None
                    target = target or self._own_package(project_root, folder, name, spec, own, from_registry, workspaces)
                    if target is not None:
                        target.metadata["sources"].append({**source, "project_root": str(project_root)})
                        continue
                    # A lockfile that takes "github:me/foo" from the registry does not prove that it is the same package.
                    is_same = locked is not None and (not locked.is_registry or _is_registry_spec(spec) or spec.startswith(_NAMED))
                    if locked is not None and locked.folder is None and is_same:
                        component = add("registry" if locked.is_registry else "local", locked.name, locked.version or "*", source)
                        if not locked.is_registry:
                            component.metadata["version_spec"] = spec
                        continue
                    if spec.startswith("catalog:"):
                        spec = _from_catalog(catalogs, folder, name, spec)
                    if not _is_registry_spec(spec) or name.startswith(_JSR):
                        component = add("local", name, "*", source)
                        component.metadata["version_spec"] = spec
                        continue
                    exact = _EXACT.fullmatch(spec)
                    component = add("registry", name, exact[1] if exact else "*", source)
                    if not exact and spec not in _ANY:
                        component.metadata.setdefault("version_spec", spec)

        self._add_depths(components.values(), direct, locks)
        return list(components.values())

    # -------------------------
    # Packages of the project
    # -------------------------

    def _read_settings(self, root: Path) -> dict[Path, dict[str, Any]]:
        """Folder -> the settings that pnpm and Yarn have there in a file of their own."""
        found: dict[Path, dict[str, Any]] = {}
        for path in self.find(root, "pnpm-workspace.yaml", ".yarnrc.yml"):
            documents = self.read_yaml(path)
            if documents and isinstance(documents[0], dict):
                found[path.parent] = {**found.get(path.parent, {}), **documents[0]}
        return found

    def _project_package(self, root: Path, folder: Path, data: dict[str, Any], add: Any) -> Component:
        path = (folder / "package.json").relative_to(root)
        version = data.get("version")
        licenses = npm_licenses(data)
        source: dict[str, Any] = {"source": path.as_posix(), **({"license": licenses[0]} if licenses else {})}
        component: Component = add("project", data["name"], version if isinstance(version, str) and version else "*", source, str(folder))
        component.path = path
        component.metadata[PROJECT_KEY] = True
        component.metadata[DECLARED_KEY] = all_of(licenses)
        return component

    def _own_package(
        self, root: Path, folder: Path, name: str, spec: str, own: dict[Path, Component], from_registry: set[str], workspaces: list[_Workspace]
    ) -> Component | None:
        """The package of the project that a dependency points at, or None."""
        if len(spec) > _LONGEST:
            return None
        kind, _, rest = spec.partition(":")
        if kind == "workspace" and not rest.startswith((".", "/")):
            # "workspace:other@*" gives another package a new name.
            name = rest.rpartition("@")[0] or name
            return next((item for item in own.values() if item.name == name), None)
        if _LOCAL.match(spec):
            path = Path(os.path.normpath(folder / (rest if kind in {"workspace", "link", "file", "portal"} else spec).removeprefix("//")))
            return own.get(path) if path == root or root in path.parents else None
        # A lockfile says that this name comes from a registry, so the package of the project is another one.
        if not _is_registry_spec(spec) or name in from_registry:
            return None
        # Without a workspace, npm takes the package from the registry, also when the project has one with the same name.
        places = [place for place, item in own.items() if item.name == name and fits(spec, item.version)]
        return next((own[place] for place in places if any(workspace.links(folder, place) for workspace in workspaces)), None)

    # -------------------------
    # Lockfiles
    # -------------------------

    def _read_lock(self, path: Path) -> _Lock | None:
        lock = _Lock(path)
        if path.suffix == ".json":
            data = self.read_json(path)
            if data is None:
                return None
            entries = self.read_table(path, data, "packages")
            # Version 2 has both tables. The old one counts when the new one holds no installed package.
            old = {} if any("node_modules/" in place for place in entries) else self.read_table(path, data, "dependencies")
            broken = [key for key, entry in [*entries.items(), *old.items()] if not isinstance(entry, dict)]
            if broken:
                self.report_problem(path, f'the entry "{broken[0][:100]}" is not a package')
            too_long = [place for place in entries if len(place) > _LONGEST_PLACE]
            if too_long:
                self.report_problem(path, f"it has a folder with a very long name: {too_long[0][:100]}")
            _read_npm_packages(lock, {place: entry for place, entry in entries.items() if len(place) <= _LONGEST_PLACE})
            _read_npm_v1(lock, old)
            needed = lock.direct - _optional_peers(entries.get("") or entries.get("."))
            if needed and not lock.packages:
                self.report_problem(path, f'it has no entry for "{min(needed)[:100]}"')
            return lock
        text = self.read_text(path)
        if text is None or not re.search(r"^[^#\s]", text, re.MULTILINE):
            return None
        if path.name == "yarn.lock" and not re.search(r"^__metadata:", text, re.MULTILINE):
            for key in _read_yarn_v1(lock, text):
                self.report_problem(path, f"this package has no version: {key[:100]}")
            if not lock.packages:
                self.report_problem(path, "no package was found in it")
            return lock
        # pnpm writes a second document for the package manager itself.
        documents = self.read_yaml(path)
        if documents is None:
            return None
        if not documents or not all(isinstance(data, dict) for data in documents):
            self.report_problem(path, "it is not a lockfile")
            return None
        for data in documents:
            (_read_yarn_modern if path.name == "yarn.lock" else _read_pnpm)(lock, data)
        return lock

    # -------------------------
    # Dependency depth
    # -------------------------

    def _add_depths(self, components: Iterable[Component], direct: set[str], locks: list[_Lock]) -> None:
        children: dict[str, list[str]] = {}
        for lock in locks:
            children.update(lock.children)
        depths, parents = dependency_depths(direct, children) if children else ({}, {})
        for component in components:
            sources = [str(item.get("source", "")) for item in component.metadata["sources"]]
            in_manifest = any(source.endswith("package.json") for source in sources)
            in_lock = any(source.endswith(_LOCKFILES) for source in sources)
            is_direct = component.name in direct
            component.metadata["is_direct"] = is_direct
            component.metadata["dependency_depth"] = depths.get(component.name, 0 if is_direct else 1)
            component.metadata["parent_packages"] = parents.get(component.name, [])
            component.metadata["dependency_source"] = "both" if in_manifest and in_lock else "lockfile" if in_lock else "manifest"
            licenses = {item["license"] for item in component.metadata["sources"] if isinstance(item.get("license"), str)}
            if licenses:
                component.metadata["licenses"] = sorted(licenses)


# ---------------------------------------------------------------------------
# package-lock.json
# ---------------------------------------------------------------------------


def _wanted(data: dict[str, Any], sections: Sequence[str] = _SECTIONS) -> Iterator[tuple[str, str]]:
    for section in sections:
        entries = data.get(section)
        for name, spec in entries.items() if isinstance(entries, dict) else ():
            if isinstance(spec, str):
                yield name, spec.strip()


def _optional_peers(data: Any) -> set[str]:
    """The packages that npm does not install on its own, so a lockfile does not need an entry for them."""
    peers = data.get("peerDependenciesMeta") if isinstance(data, dict) else None
    found = {name for name, entry in peers.items() if isinstance(entry, dict) and entry.get("optional") is True} if isinstance(peers, dict) else set()
    return found - {name for name, _ in _wanted(data, [section for section in _SECTIONS if section != "peerDependencies"])} if found else found


def _read_npm_packages(lock: _Lock, entries: dict[str, Any]) -> None:
    """Versions 2 and 3: every folder with its own entry."""
    top = lock.path.parent
    packages: dict[str, _Locked] = {}
    for place, entry in entries.items():
        if place in ("", ".") or not isinstance(entry, dict):
            continue
        folder = None
        name = entry.get("name")
        if not isinstance(name, str):
            name = place.rpartition("node_modules/")[2]
        if entry.get("link"):
            folder = Path(os.path.normpath(top / str(entry.get("resolved", ""))))
        elif "node_modules/" not in place:
            folder = Path(os.path.normpath(top / place))
        version = entry.get("version")
        metadata = {key: entry[key] for key in ("license", "resolved", "integrity") if isinstance(entry.get(key), str)}
        is_registry = folder is None and _is_from_registry(name, entry.get("resolved"))
        packages[place] = _Locked(
            name,
            version if isinstance(version, str) and is_registry else None,
            {"path": place, **metadata},
            is_registry=is_registry,
            folder=folder,
        )
        children = [child for child, _ in _wanted(entry, ("dependencies", "optionalDependencies", "peerDependencies"))]
        if children and "node_modules/" in place:
            lock.children[name] = children
    lock.packages = list(packages.values())
    # Folders that have a folder "node_modules" with a package.
    above = {place.rpartition("node_modules/")[0] for place in packages if "node_modules/" in place}

    for place, entry in entries.items():
        if "node_modules/" in place or not isinstance(entry, dict):
            continue
        place = "" if place == "." else place
        folder = top / place if place else top
        # Node looks in the folder itself first, then in each folder above it.
        steps = [f"{step}/" for step in place.split("/")] if place else []
        starts = [start for count in range(len(steps), -1, -1) if (start := "".join(steps[:count])) in above]
        for name, spec in _wanted(entry):
            if not place:
                lock.direct.add(name)
            found = next((package for start in starts if (package := packages.get(f"{start}node_modules/{name}"))), None)
            if found:
                lock.note_range(folder, name, spec, found)


def _read_npm_v1(lock: _Lock, entries: dict[str, Any], is_top: bool = True) -> None:
    """Version 1 has no ranges. ``find`` checks that the version of an entry is the one that package.json asks for."""
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        version = str(entry.get("version") or "")
        key = name
        if version.startswith("npm:"):
            # "vite" can be another name for "npm:rolldown-vite@7.0.0".
            name, version = _split_key(version.removeprefix("npm:"))
        is_registry = bool(_EXACT.fullmatch(version)) and _is_from_registry(name, entry.get("resolved"))
        metadata = {key: entry[key] for key in ("license", "resolved", "integrity") if isinstance(entry.get(key), str)}
        package = _Locked(name, version if is_registry else None, metadata, is_registry=is_registry)
        lock.packages.append(package)
        requires = entry.get("requires")
        if isinstance(requires, dict):
            lock.children[name] = list(requires)
        if is_top:
            lock.top[key] = package
        if isinstance(entry.get("dependencies"), dict):
            _read_npm_v1(lock, entry["dependencies"], is_top=False)


# ---------------------------------------------------------------------------
# yarn.lock
# ---------------------------------------------------------------------------


def _split_key(key: str) -> tuple[str, str]:
    """ "@scope/name@^1.0" is the name "@scope/name" and the range "^1.0"."""
    name, _, spec = key[1:].partition("@")
    return key[:1] + name, spec


def _read_yarn_v1(lock: _Lock, text: str) -> list[str]:
    """Fills ``lock``. Returns the entries without a version."""
    broken = []
    for block in re.split(r"\n(?=[^\s#])", f"\n{text}"):
        head, _, body = block.strip("\n").partition("\n")
        keys = [item.strip().strip('"') for item in head.rstrip(": \t\r").split(",")]
        fields = dict(re.findall(r'^  "?(version|resolved|integrity)"? "?([^"\r\n]+)"?', body, re.MULTILINE))
        if not head or head.startswith("#"):
            continue
        name, spec = _split_key(keys[0])
        if spec.startswith("npm:"):
            name = _split_key(spec[4:])[0]
        if "version" not in fields:
            broken.append(head)
            continue
        specs = [_split_key(key)[1] for key in keys]
        is_registry = all(spec.startswith("npm:") or _is_registry_spec(spec) for spec in specs) and _is_from_registry(name, fields.get("resolved"))
        metadata = {key: value for key, value in fields.items() if key != "version"}
        package = _Locked(name, fields["version"] if is_registry else None, metadata, is_registry=is_registry)
        lock.packages.append(package)
        needs = re.search(r"^  (?:dependencies|optionalDependencies):\s*\n((?:    .*\n?)+)", f"{body}\n", re.MULTILINE)
        if needs:
            lock.children[name] = [line.strip().strip('"').split('" ')[0].split(" ")[0].strip('"') for line in needs[1].splitlines()]
        for key in keys:
            lock.note_range(None, *_split_key(key), package)
    return broken


def _read_yarn_modern(lock: _Lock, data: dict[str, Any]) -> None:
    for keys, entry in data.items():
        if keys == "__metadata" or not isinstance(entry, dict):
            continue
        first = str(keys).split(",")[0].strip()
        name, source = _split_key(str(entry.get("resolution") or first))
        folder = None
        if source.startswith("patch:"):
            # A patched copy of a registry package: "patch:fsevents@npm%3A2.3.3#optional!builtin<...>".
            name, source = _split_key(unquote(source.removeprefix("patch:")).split("#")[0])
        if source.startswith("workspace:"):
            folder = Path(os.path.normpath(lock.path.parent / source.removeprefix("workspace:")))
        # A package from another registry has its address here: "npm:1.0.0::__archiveUrl=https%3A%2F%2F...".
        source, _, address = source.partition("::")
        address = unquote(address.partition("__archiveUrl=")[2])
        is_registry = (source.startswith("npm:") or _EXACT.fullmatch(source) is not None) and _is_from_registry(name, address)
        version = entry.get("version")
        package = _Locked(
            name,
            version if is_registry and isinstance(version, str) else None,
            {"specifier": str(keys)},
            is_registry=is_registry,
            folder=folder,
        )
        lock.packages.append(package)
        if isinstance(entry.get("dependencies"), dict) and folder is None:
            lock.children[name] = list(entry["dependencies"])
        for key in str(keys).split(","):
            wanted, spec = _split_key(key.strip())
            lock.note_range(None, wanted, spec, package)


# ---------------------------------------------------------------------------
# pnpm-lock.yaml
# ---------------------------------------------------------------------------

# "/name/1.0.0", "/name@1.0.0(peer)", "name@1.0.0", each also with a scope. Old files can start with the registry.
_PNPM_KEY = re.compile(r"(?:registry\.npmjs\.org)?/?((?:@[^/@]+/)?[^/@]+)[@/](\d+\.\d+\.\d+[^_()/]*)(?:[_(/].*)?")


def _pnpm_package(key: str, entry: Any) -> _Locked:
    entry = entry if isinstance(entry, dict) else {}
    metadata = {"path": key, **({"license": entry["license"]} if isinstance(entry.get("license"), str) else {})}
    match = _PNPM_KEY.fullmatch(key)
    if match:
        resolution = entry.get("resolution")
        is_registry = _is_from_registry(match[1], resolution.get("tarball") if isinstance(resolution, dict) else None)
        return _Locked(match[1], match[2] if is_registry else None, metadata, is_registry=is_registry)
    # "foo@file:libs/foo", "foo@https://..." or "github.com/me/foo/abc123".
    name, _ = _split_key(key) if "@" in key[1:] else (key, "")
    return _Locked(str(entry.get("name") or name), None, metadata, is_registry=False)


def _read_pnpm(lock: _Lock, data: dict[str, Any]) -> None:
    top = lock.path.parent
    entries = data.get("packages")
    entries = entries if isinstance(entries, dict) else {}
    snapshots = data.get("snapshots")
    # A file that is not complete can have a package in only one of the two lists.
    extra = [key for key in snapshots if key not in entries and key.split("(")[0] not in entries] if isinstance(snapshots, dict) else []
    packages = {str(key): _pnpm_package(str(key), entry) for key, entry in [*entries.items(), *((key, None) for key in extra)]}
    for key, item in packages.items():
        _, _, place = key.partition("@file:")
        if place:
            # A folder on disk. It can be a package of the project.
            item.folder = Path(os.path.normpath(top / re.sub(r"\(.*", "", place)))
    lock.packages += packages.values()
    by_version = {(match[1], match[2]): item for key, item in packages.items() if (match := _PNPM_KEY.fullmatch(key))}

    for group in (snapshots, entries):
        for key, entry in group.items() if isinstance(group, dict) else ():
            if isinstance(entry, dict):
                children = [name for section in ("dependencies", "optionalDependencies") for name in entry.get(section) or {}]
                if children:
                    lock.children.setdefault(_pnpm_package(str(key), entry).name, children)

    # Version 13 calls them projects.
    importers = data.get("importers") or data.get("projects")
    for place, entry in importers.items() if isinstance(importers, dict) else ((".", data),):
        if not isinstance(entry, dict):
            continue
        folder = Path(os.path.normpath(top / str(place)))
        specifiers = entry.get("specifiers")
        specifiers = specifiers if isinstance(specifiers, dict) else {}
        for section in _SECTIONS:
            wanted = entry.get(section)
            for name, value in wanted.items() if isinstance(wanted, dict) else ():
                lock.direct.add(name)
                spec = value.get("specifier") if isinstance(value, dict) else specifiers.get(name)
                version = str(value.get("version") if isinstance(value, dict) else value)
                # An alias has the real name in its version: "rolldown-vite@7.0.0".
                target = by_version.get((name, re.split(r"[_(]", version)[0])) or packages.get(version) or packages.get(version.split("(")[0])
                if target is None and _EXACT.fullmatch(version):
                    target = _pnpm_package(f"{name}@{version}", None)
                    lock.packages.append(target)
                if target is None and version.startswith("link:"):
                    # The project package, or a folder outside the project.
                    path = Path(os.path.normpath(folder / version.removeprefix("link:")))
                    target = _Locked(name, None, {"path": version}, is_registry=False, folder=path)
                    lock.packages.append(target)
                if spec is not None and target is not None:
                    lock.note_range(folder, name, str(spec), target)


# ---------------------------------------------------------------------------
# Versions
# ---------------------------------------------------------------------------


def _is_registry_spec(spec: str) -> bool:
    """True only for a range or a tag. npm reads everything else as an address, a path or another name."""
    return not spec or (len(spec) <= _LONGEST and _RANGE.fullmatch(spec) is not None and not spec.lower().endswith(_ARCHIVE))


def _is_from_registry(name: str, url: object) -> bool:
    """True when the address is the one that a registry, or a copy of it, has for this package.

    A lockfile without an address means the registry. "/-/" alone does not prove
    it, because GitLab has it in the address of every archive.
    """
    if name.startswith(_JSR):
        return False
    if not isinstance(url, str) or not url:
        return True
    parts = urlsplit(url)
    base = re.escape(name.rpartition("/")[2])
    return parts.scheme in {"http", "https"} and bool(
        re.search(rf"/{re.escape(name)}/-/(?:@[^/]+/)?{base}-\d[^/]*\.tgz$", unquote(parts.path), re.IGNORECASE)
    )


def _catalogs(manifests: dict[Path, dict[str, Any]], settings: dict[Path, dict[str, Any]]) -> dict[Path, dict[str, Any]]:
    """Folder -> what "catalog:" means there. pnpm and Yarn have it in their settings, and Bun in package.json."""
    found: dict[Path, dict[str, Any]] = {}
    for folder, data in manifests.items():
        places = (data, data.get("workspaces"))
        found[folder] = {key: table for place in places if isinstance(place, dict) for key in ("catalog", "catalogs") if (table := place.get(key))}
    return {folder: {**found.get(folder, {}), **settings.get(folder, {})} for folder in {**found, **settings}}


def _overrides(data: dict[str, Any], settings: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """The packages that npm, Yarn and pnpm take in place of others, and their ranges."""
    pnpm = data.get("pnpm")
    places = [data.get("overrides"), data.get("resolutions"), pnpm.get("overrides") if isinstance(pnpm, dict) else None, settings.get("overrides")]
    tables = [("", place) for place in places if isinstance(place, dict)]
    while tables:
        above, table = tables.pop()
        for key, spec in table.items():
            match = _OVERRIDE.fullmatch(key[:_LONGEST])
            name = above if key == "." else match[1] if match else key
            if isinstance(spec, dict):
                tables.append((name, spec))
            # "$foo" is the range of a direct dependency, and "-" removes a package.
            elif isinstance(spec, str) and not spec.startswith("$") and spec != "-":
                yield name, spec


def _config_dependencies(data: dict[str, Any], settings: dict[str, Any]) -> dict[str, Any]:
    """The packages that pnpm installs for its own settings. Their version can have a checksum after "+"."""
    pnpm = data.get("pnpm")
    places = [pnpm.get("configDependencies") if isinstance(pnpm, dict) else None, settings.get("configDependencies")]
    found = {name: value for place in places if isinstance(place, dict) for name, value in place.items()}
    return {name: value.partition("+")[0] if isinstance(value, str) else value for name, value in found.items()}


def _from_catalog(catalogs: dict[Path, dict[str, Any]], folder: Path, name: str, spec: str) -> str:
    """The range behind "catalog:" or "catalog:name". The same text when LCC does not find it."""
    key = spec.removeprefix("catalog:")
    for place in (folder, *folder.parents):
        settings = catalogs.get(place, {})
        named = settings.get("catalogs")
        table = named.get(key or "default") if isinstance(named, dict) else None
        table = table or (settings.get("catalog") if key in {"", "default"} else None)
        if isinstance(table, dict) and isinstance(table.get(name), str):
            return " ".join(table[name].split())
    return spec


def fits(spec: str, version: str) -> bool:
    """True when ``version`` is inside the range ``spec``. False when LCC cannot tell."""
    if spec in _ANY:
        return True
    if len(spec) > _LONGEST:
        return False
    number = re.fullmatch(r"(\d{1,15})\.(\d{1,15})\.(\d{1,15})(-[\w.-]+)?(?:\+[\w.-]+)?", version)
    exact = _EXACT.fullmatch(spec)
    if exact:
        return exact[1] == version.partition("+")[0]
    if not number or number[4]:
        # A pre-release is only inside a range that names it.
        return False
    value = (int(number[1]), int(number[2]), int(number[3]))
    return any(_fits_all(part, value) for part in spec.split("||"))


def _fits_all(text: str, value: tuple[int, int, int]) -> bool:
    words = text.split()
    parts: list[str] = []
    for index, word in enumerate(words):
        if word == "-" and 0 < index < len(words) - 1:
            # "1.0 - 2.0" is ">=1.0 <=2.0".
            parts[-1] = f">={parts[-1]}"
            parts.append("<=")
        elif parts and not parts[-1].strip("~^<>="):
            # ">= 1.0"
            parts[-1] += word
        else:
            parts.append(word)
    return bool(parts) and all(_fits_one(part, value) for part in parts)


def _fits_one(part: str, value: tuple[int, int, int]) -> bool:
    match = re.fullmatch(r"([~^]|[<>]?=?)v?(\d{1,15}|[xX*])(?:\.(\d{1,15}|[xX*]))?(?:\.(\d{1,15}|[xX*]))?", part)
    if not match:
        return False
    given = [int(item) for item in match.groups()[1:] if item and item.isdigit()]
    if not given:
        return match[1] in ("", "^", "~", "=", ">=", "<=")
    low = (*given, 0, 0)[:3]
    # The first version after "1" is 2.0.0, and after "1.2" it is 1.3.0.
    after = _next(low, len(given) - 1)
    if match[1] == "^":
        first = next((index for index, number in enumerate(given) if number), len(given) - 1)
        return low <= value < _next(low, first)
    if match[1] == "~":
        return low <= value < _next(low, min(1, len(given) - 1))
    return {"": low <= value < after, "=": low <= value < after, ">=": value >= low, "<": value < low}.get(
        match[1], value >= after if match[1] == ">" else value < after
    )


def _next(version: tuple[int, ...], index: int) -> tuple[int, ...]:
    return (*version[:index], version[index] + 1, *([0] * (2 - index)))
