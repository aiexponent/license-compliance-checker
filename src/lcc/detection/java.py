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
Maven ecosystem detector implementation.
"""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lcc.detection.base import LONGEST_PATH, Detector
from lcc.models import Component, ComponentType
from lcc.policy.expression import is_known_name
from lcc.resolution.assets import PROJECT_KEY
from lcc.resolution.filesystem import DECLARED_KEY
from lcc.resolution.statements import names_in

# "mvn -f" can take a file with another name, such as pom-java8.xml.
_MANIFESTS = ("pom.xml", "pom[-_.]*.xml")
_PROPERTY = re.compile(r"\$\{([^{}]{1,200})\}")
# Where a pom.xml names packages, and what each place is for. A profile has the same places again.
_PLACES = (
    ("{*}dependencies", "runtime"),
    ("{*}dependencyManagement/{*}dependencies", "managed"),
    *((f"{{*}}build/{place}{{*}}plugins/{{*}}plugin/{{*}}dependencies", "plugin") for place in ("", "{*}pluginManagement/")),
    *(
        (f"{{*}}build/{place}{{*}}plugins/{{*}}plugin/{{*}}configuration/{{*}}annotationProcessorPaths", "provided")
        for place in ("", "{*}pluginManagement/")
    ),
)


_PROFILE = "{*}profiles/{*}profile/"


@dataclass(frozen=True)
class _Managed:
    """The version that ``dependencyManagement`` gives to a package, or a list of versions (BOM) that it imports."""

    group: str | None
    artifact: str | None
    version: str | None
    is_list: bool


@dataclass(eq=False)
class _Pom:
    """One pom.xml. Its own values come first, then those of its parents."""

    path: Path
    root: ET.Element
    # The parents inside the scan, the nearest one first. ``link`` fills it in.
    parents: list[_Pom] = field(default_factory=list)
    values: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        above = self.root.find("{*}parent")
        self.parent = (_text(above, "groupId"), _text(above, "artifactId"), _text(above, "version"))
        self.artifact = _text(self.root, "artifactId")
        self.group = _text(self.root, "groupId") or self.parent[0]
        self.version = _text(self.root, "version") or self.parent[2]
        self.licenses = [_text(item, "name") or "unnamed license" for item in self.root.iterfind("{*}licenses/{*}license")]
        self.properties = {str(item.tag).rpartition("}")[2]: (item.text or "").strip() for item in self.root.iterfind("{*}properties/*")}
        # Maven 4 has the name "subprojects" for the same list.
        places = [f"{prefix}{{*}}{name}s/{{*}}{name}" for prefix in ("", _PROFILE) for name in ("module", "subproject")]
        self.modules = [text for place in places for item in self.root.iterfind(place) if (text := (item.text or "").strip())]
        # The entries of dependencyManagement, in the order of the file.
        self.managed = [
            _Managed(_text(item, "groupId"), _text(item, "artifactId"), _text(item, "version"), _text(item, "scope") == "import")
            for prefix in ("", _PROFILE)
            for item in self.root.iterfind(f"{prefix}{_PLACES[1][0]}/*")
        ]
        self._versions: dict[str, str] | None = None
        self._lists: list[tuple[str, str]] = []

    def link(self, poms: dict[tuple[str | None, str | None, str | None], _Pom]) -> None:
        """Find the parents and the values of the properties. A parent of another version is another project."""
        above = poms.get(self.parent)
        while above is not None and above is not self and above not in self.parents:
            self.parents.append(above)
            above = poms.get(above.parent)
        for pom in (*reversed(self.parents), self):
            self.values.update(pom.properties)
        own = {"version": self.version, "groupId": self.group, "artifactId": self.artifact}
        own |= {"parent.groupId": self.parent[0], "parent.artifactId": self.parent[1], "parent.version": self.parent[2]}
        self.values.update({f"{prefix}.{key}": value for prefix in ("project", "pom") for key, value in own.items() if value})
        self.group, self.version = self.fill_in(self.group), self.fill_in(self.version)

    @property
    def name(self) -> str | None:
        return f"{self.group}:{self.artifact}" if self.group and self.artifact else None

    def versions(self) -> tuple[dict[str, str], list[tuple[str, str]]]:
        """Name -> version from ``dependencyManagement`` here and in the parents, and the lists that they import.

        The first entry for a name counts. An import counts after all plain entries, as in Maven.
        """
        if self._versions is None:
            self._versions = {}
            for entry in (entry for pom in (self, *self.parents) for entry in pom.managed):
                name, version = f"{self.fill_in(entry.group)}:{self.fill_in(entry.artifact)}", self.fill_in(entry.version)
                if version and entry.is_list:
                    self._lists.append((name, version))
                elif version:
                    self._versions.setdefault(name, version)
        return self._versions, self._lists

    def fill_in(self, text: str | None) -> str | None:
        """Put the values of this project in place of ``${project.version}`` and its own properties."""
        for _ in range(5):
            # A property can name another one. The limit is for a file where they grow without end.
            if text is None or len(text) > 500 or "${" not in text:
                break
            text = _PROPERTY.sub(lambda match: self.values.get(match[1], match[0]), text)
        return text


class MavenDetector(Detector):
    """
    Detects Maven components by parsing pom.xml files.
    """

    def __init__(self) -> None:
        super().__init__(name="maven")

    def supports(self, project_root: Path) -> bool:
        return bool(self.find(project_root, *_MANIFESTS))

    def discover(self, project_root: Path) -> Sequence[Component]:
        poms = [pom for path in self.find(project_root, *_MANIFESTS) if (pom := self._read(path)) is not None]
        by_id = {(pom.group, pom.artifact, pom.version): pom for pom in reversed(poms)}
        for pom in poms:
            pom.link(by_id)
        by_name = {(pom.name, pom.version): pom for pom in reversed(poms)}
        components: dict[tuple[str, str], Component] = {}
        builds = _builds(poms)
        own: dict[str, list[Component]] = {}

        def add_source(component: Component, pom: _Pom, metadata: dict[str, Any]) -> None:
            source = pom.path.relative_to(project_root).as_posix()
            component.metadata["sources"].append({"source": source, **metadata, "project_root": str(project_root)})

        # The modules of the project come first, because others can need them.
        for pom in poms:
            if pom.name is None:
                continue
            component = self._component(project_root, pom, pom.name, pom.version)
            component.metadata[PROJECT_KEY] = True
            component.metadata[DECLARED_KEY] = _declared(pom)
            add_source(component, pom, {"type": "project", "packaging": _text(pom.root, "packaging") or "jar"})
            own.setdefault(pom.name, []).append(component)

        for pom in poms:
            for name, version, metadata in self._dependencies(pom):
                version = version or _managed(pom, name, by_name)
                # Without a version, LCC cannot tell that it is the module of the project. A project of another
                # build comes from the registry, also when it has the same name and version.
                module = next((item for item in own.get(name, []) if item.version == version and builds[item.path or pom.path] == builds[pom.path]), None)
                if module is not None:
                    add_source(module, pom, metadata)
                    continue
                key = (name, version or "*")
                if key not in components:
                    components[key] = self._component(project_root, pom, *key)
                add_source(components[key], pom, metadata)

        return [*(item for modules in own.values() for item in modules), *components.values()]

    def _component(self, root: Path, pom: _Pom, name: str, version: str | None) -> Component:
        return Component(
            type=ComponentType.JAVA,
            name=name,
            version=version or "*",
            path=pom.path,
            metadata={
                "sources": [],
                "project_root": str(root),
                # pom.xml is a manifest only. There is no lock file.
                "is_direct": True,
                "dependency_depth": 0,
                "parent_packages": [],
                "dependency_source": "manifest",
            },
        )

    def _read(self, path: Path) -> _Pom | None:
        root = self.read_xml(path)
        # Another tool can have a file with a name such as pom-rules.xml.
        is_other = root is not None and path.name != "pom.xml" and str(root.tag).rpartition("}")[2] != "project"
        return None if root is None or is_other else _Pom(path, root)

    def _dependencies(self, pom: _Pom) -> Iterator[tuple[str, str | None, dict[str, Any]]]:
        for prefix in ("", "{*}profiles/{*}profile/"):
            for place, scope in _PLACES:
                for dependency in pom.root.iterfind(f"{prefix}{place}/*"):
                    group, artifact = pom.fill_in(_text(dependency, "groupId")), pom.fill_in(_text(dependency, "artifactId"))
                    if not group or not artifact:
                        self.report_problem(pom.path, f"a dependency has no groupId or no artifactId: {group or artifact or 'no name'}")
                        continue
                    metadata: dict[str, Any] = {"scope": _text(dependency, "scope") or scope}
                    classifier, optional = _text(dependency, "classifier"), _text(dependency, "optional")
                    if classifier:
                        metadata["classifier"] = classifier
                    if optional:
                        metadata["optional"] = optional.lower() == "true"
                    yield f"{group}:{artifact}", pom.fill_in(_text(dependency, "version")), metadata


def _managed(pom: _Pom, name: str, poms: dict[tuple[str | None, str | None], _Pom]) -> str | None:
    """The version that ``dependencyManagement`` of a project inside the scan gives to a package."""
    seen = {pom}
    rest = [pom]
    while rest:
        versions, lists = rest.pop().versions()
        if name in versions:
            return versions[name]
        # A list of versions can be a module of the same project.
        boms = [bom for key in lists if (bom := poms.get(key)) is not None and bom not in seen]
        seen.update(boms)
        rest += reversed(boms)
    return None


def _builds(poms: list[_Pom]) -> dict[Path, Path]:
    """Each pom.xml -> the first one of its build. ``<modules>`` and ``<subprojects>`` join projects to one build."""
    paths = {pom.path for pom in poms}
    first = {path: path for path in paths}

    def top(path: Path) -> Path:
        while first[path] != path:
            first[path] = first[first[path]]
            path = first[path]
        return path

    for pom in poms:
        for module in pom.modules:
            place = Path(os.path.normpath(pom.path.parent / str(pom.fill_in(module)))) if len(module) <= LONGEST_PATH else pom.path
            target = next((path for path in (place, place / "pom.xml") if path in paths), None)
            if target is not None:
                first[top(target)] = top(pom.path)
    return {path: top(path) for path in paths}


def _declared(pom: _Pom) -> str | None:
    """The licenses in this pom.xml, or else those of its parent, as Maven does it."""
    licenses = next((item.licenses for item in (pom, *pom.parents) if item.licenses), [])
    # A list of licenses does not say that one of them is enough.
    names = [found[0] if is_known_name(text) and len(found := names_in(text)) == 1 else text for text in licenses]
    return names[0] if len(names) == 1 else " AND ".join(f"({name})" for name in names) or None


def _text(element: ET.Element | None, tag: str) -> str | None:
    child = element.find(f"{{*}}{tag}") if element is not None else None
    return (child.text or "").strip() or None if child is not None else None
