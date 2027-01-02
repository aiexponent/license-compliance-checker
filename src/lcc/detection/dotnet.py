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
.NET/NuGet ecosystem detector implementation.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from lcc.detection.base import Detector
from lcc.models import Component, ComponentType

# Name, version and details.
PackageSpec = tuple[str, str | None, dict[str, Any]]

_PROJECT_FILES = ("*.csproj", "*.fsproj", "*.vbproj", "*.vcxproj", "*.sqlproj", "*.wixproj", "*.proj")
# Shared settings, such as Directory.Build.props and Directory.Packages.props. Other tools use these endings too.
_SHARED_FILES = ("*.props", "*.targets")
# NuGet also reads packages.MyApp.config, for one project of a folder.
_MANIFESTS = ("packages.config", "packages.*.config", *_PROJECT_FILES, *_SHARED_FILES, "*.nuspec", "project.json", "paket.dependencies")
# Lists that LCC does not read yet.
_UNREAD = ("packages.lock.json", "paket.lock")
_REFERENCES = frozenset({"packagereference", "packageversion", "globalpackagereference", "packagedownload", "dotnetclitoolreference"})
_DETAILS = ("PrivateAssets", "IncludeAssets", "ExcludeAssets")
# Lines of paket.dependencies that name no package.
_PAKET_SETTING = re.compile(r"(?:source|group|version|strategy|cache|storage|framework|external_lock)\b|[\w-]+\s?:", re.IGNORECASE)


class DotNetDetector(Detector):
    """
    Detects .NET packages in every folder of a project.

    Supports:
    - .csproj, .fsproj, .vbproj and other MSBuild projects (PackageReference)
    - .props and .targets files that projects share (also PackageVersion)
    - packages.config (legacy) and .nuspec
    - project.json (legacy .NET Core)
    - paket.dependencies (Paket package manager)
    """

    def __init__(self) -> None:
        super().__init__(name="dotnet")

    def supports(self, project_root: Path) -> bool:
        """Check if project has .NET manifests."""
        return bool(self.find(project_root, *_MANIFESTS, *_UNREAD, ignore_case=True))

    def discover(self, project_root: Path) -> Sequence[Component]:
        """Discover .NET packages from NuGet manifests."""
        # MSBuild and NuGet do not care about upper and lower case, as in Packages.config.
        manifests = self.find(project_root, *_MANIFESTS, ignore_case=True)
        found = {path: list(self._read(path)) for path in manifests}
        # Directory.Packages.props holds the versions for the projects below it.
        central = {(path.parent, name.lower()): version for path, specs in found.items() for name, version, _ in specs if version and path.suffix.lower() == ".props"}

        components: dict[tuple[str, str], Component] = {}
        for path, specs in found.items():
            for name, version, metadata in specs:
                version = version or next((central[key] for folder in path.parents if (key := (folder, name.lower())) in central), None) or "*"
                # NuGet names are the same in upper and lower case.
                component = components.setdefault(
                    (name.lower(), version),
                    Component(
                        type=ComponentType.DOTNET,
                        name=name,
                        version=version,
                        metadata={
                            "sources": [],
                            "project_root": str(project_root),
                            # LCC reads no lock file of .NET, so every package is a direct one.
                            "is_direct": True,
                            "dependency_depth": 0,
                            "parent_packages": [],
                            "dependency_source": "manifest",
                        },
                    ),
                )
                source = path.relative_to(project_root).as_posix()
                component.metadata["sources"].append({"source": source, "project_root": str(project_root), **metadata})
        self.report_unread_files(project_root, *_UNREAD, read={path.parent for path, specs in found.items() if specs})
        return list(components.values())

    def _read(self, path: Path) -> Iterator[PackageSpec]:
        if path.name.lower() == "project.json":
            return self._project_json(path)
        if path.name.lower() == "paket.dependencies":
            return self._paket_dependencies(path)
        if path.suffix.lower() in {".props", ".targets"} and "<Project" not in (self.read_text(path, errors="replace") or ""):
            return iter(())
        root = self.read_xml(path)
        return iter(()) if root is None else _packages(root)

    def _project_json(self, path: Path) -> Iterator[PackageSpec]:
        """The packages in "dependencies" and "tools", also those of one framework."""
        data = self.read_json(path) or {}
        frameworks = self.read_table(path, data, "frameworks").values()
        for part in (data, *(item for item in frameworks if isinstance(item, dict))):
            for key in ("dependencies", "tools"):
                for name, spec in self.read_table(path, part, key).items():
                    # Either "Name": "9.0.1", or a map with the version and a type.
                    details = spec if isinstance(spec, dict) else {"version": spec}
                    version = details.get("version")
                    yield name, version if isinstance(version, str) else None, {"type": details["type"]} if details.get("type") else {}

    def _paket_dependencies(self, path: Path) -> Iterator[PackageSpec]:
        """Lines such as ``nuget FSharp.Core >= 4.7.2``."""
        for number, line in enumerate((self.read_text(path) or "").splitlines(), start=1):
            words = line.split()
            if not words or words[0].startswith(("#", "//")):
                continue
            if words[0].lower() in {"nuget", "clitool"} and len(words) > 1:
                constraint = " ".join(words[2:])
                yield words[1], constraint if re.fullmatch(r"[0-9.]+", constraint) else None, {"constraint": constraint} if constraint else {}
            elif not _PAKET_SETTING.match(" ".join(words)):
                # "github", "git", "gist" and "http" take code from another place.
                self.report_line(path, number, line)


def _packages(root: ET.Element) -> Iterator[PackageSpec]:
    """The packages in an MSBuild project, a packages.config or a .nuspec."""
    for item in root.iter():
        kind = str(item.tag).rpartition("}")[2].lower()
        if kind in {"package", "dependency"} and item.get("id"):
            framework = item.get("targetFramework")
            yield str(item.get("id")), item.get("version"), {"targetFramework": framework} if framework else {}
        elif kind in _REFERENCES:
            metadata = {key[0].lower() + key[1:]: value for key in _DETAILS if (value := item.get(key))}
            # The version can be an element of its own too.
            version = next((value.strip() for key in ("VersionOverride", "Version") if (value := item.get(key) or item.findtext(f"{{*}}{key}"))), None)
            # "Update" changes a package that another file names.
            for name in (item.get("Include") or item.get("Update") or "").split(";"):
                if name.strip():
                    yield name.strip(), version or None, metadata
        elif kind == "reference" and (place := (item.findtext("{*}HintPath") or "").strip()) and "packages" not in re.split(r"[\\/]", place.lower()):
            # A .dll file from a folder of the project. Packages of NuGet are in "packages", and packages.config names them.
            yield (item.get("Include") or place).split(",")[0].strip(), None, {"file": place}
