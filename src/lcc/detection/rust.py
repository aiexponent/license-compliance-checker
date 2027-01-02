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
Rust ecosystem detector implementation.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from lcc.detection.base import Detector, dependency_depths
from lcc.models import Component, ComponentType
from lcc.resolution.assets import NO_REGISTRY_KEY, PROJECT_KEY
from lcc.resolution.filesystem import DECLARED_KEY

# Cargo also reads the old spelling with "_".
_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")
_DETAILS = ("git", "path", "features", "optional", "default-features", "registry", "package")


class CargoDetector(Detector):
    """
    Detects Cargo crates from Cargo.toml and Cargo.lock files.
    """

    def __init__(self) -> None:
        super().__init__(name="cargo")

    def supports(self, project_root: Path) -> bool:
        return bool(self.find(project_root, "Cargo.toml", "Cargo.lock"))

    def discover(self, project_root: Path) -> Sequence[Component]:
        components: dict[tuple[bool, str, str], Component] = {}

        def add_source(component: Component, path: Path, metadata: dict[str, Any]) -> None:
            source = path.relative_to(project_root).as_posix()
            component.metadata["sources"].append({"source": source, **metadata, "project_root": str(project_root)})

        def new(path: Path, name: str, version: str | None) -> Component:
            metadata = {"sources": [], "project_root": str(project_root)}
            return Component(type=ComponentType.RUST, name=name, version=version or "*", path=path, metadata=metadata)

        def add(path: Path, name: str, version: str | None, metadata: dict[str, Any], *, is_local: bool) -> None:
            key = (is_local, name, version or "*")
            if key not in components:
                components[key] = new(path, name, version)
                if is_local:
                    components[key].metadata[NO_REGISTRY_KEY] = True
            add_source(components[key], path, metadata)

        manifests = {path.parent: data for path in self.find(project_root, "Cargo.toml") if (data := self.read_toml(path)) is not None}

        # The crates of the project come first, because others can point at them.
        own: dict[Path, Component] = {}
        for folder, data in manifests.items():
            package = _table(data, "package")
            name = package.get("name")
            if not isinstance(name, str):
                continue
            shared = _table(_workspace(folder, manifests), "package")
            version, declared = (_inherited(package, shared, key) for key in ("version", "license"))
            # "MIT/Apache-2.0" is the old way to write a choice. Cargo reads it as OR.
            declared = declared.replace("/", " OR ") if declared else None
            own[folder] = component = new(folder / "Cargo.toml", name, version)
            component.metadata[PROJECT_KEY] = True
            component.metadata[DECLARED_KEY] = declared
            details = {key: value for key, value in {"edition": package.get("edition"), "license": declared}.items() if isinstance(value, str)}
            add_source(component, folder / "Cargo.toml", {"type": "package", **details})

        direct: set[str] = set()
        for folder, data in manifests.items():
            shared = _table(_workspace(folder, manifests), "dependencies")
            for section, alias, value in self._dependencies(folder / "Cargo.toml", data):
                place = folder
                if isinstance(value, dict) and value.get("workspace") is True:
                    place = next((top for top in (folder, *folder.parents) if _table(manifests.get(top, {}), "workspace")), folder)
                    value = shared.get(alias, {})
                details = value if isinstance(value, dict) else {"version": value}
                # "alias = { package = 'real-name' }"
                name = details.get("package") or alias
                metadata = {"section": section, **{key.replace("-", "_"): details[key] for key in _DETAILS if details.get(key) is not None}}
                direct.add(name)
                target = own.get(Path(os.path.normpath(place / str(details["path"])))) if details.get("path") else None
                if target is not None:
                    add_source(target, folder / "Cargo.toml", metadata)
                    continue
                is_local = bool(details.get("path") or details.get("git"))
                version = details.get("version")
                add(folder / "Cargo.toml", name, version if isinstance(version, str) and not is_local else None, metadata, is_local=is_local)

        children: dict[str, list[str]] = {}
        for path in self.find(project_root, "Cargo.lock"):
            lock = self.read_toml(path) or {}
            packages = lock.get("package")
            for package in packages if isinstance(packages, list) else ():
                name, version, source = package.get("name"), package.get("version"), package.get("source")
                if not isinstance(name, str) or not isinstance(version, str):
                    self.report_problem(path, f"this package has no name or no version: {str(name)[:100]}")
                    continue
                needs = package.get("dependencies")
                children[name] = [str(item).split()[0] for item in needs if str(item).strip()] if isinstance(needs, list) else []
                metadata = {"source_url": source} if isinstance(source, str) else {}
                if isinstance(package.get("checksum"), str):
                    metadata["checksum"] = package["checksum"]
                # Cargo writes no source for a crate on disk.
                crate = next((item for item in own.values() if (item.name, item.version) == (name, version)), None) if source is None else None
                if crate is not None:
                    add_source(crate, path, metadata)
                else:
                    add(path, name, version, metadata, is_local=source is None or str(source).startswith("git+"))

        found = [*own.values(), *components.values()]
        depths, parents = dependency_depths(direct, children) if children else ({}, {})
        for component in found:
            in_lock = {str(item["source"]).endswith("Cargo.lock") for item in component.metadata["sources"]}
            is_direct = component.name in direct
            component.metadata["is_direct"] = is_direct
            component.metadata["dependency_depth"] = depths.get(component.name, 0 if is_direct else 1)
            component.metadata["parent_packages"] = parents.get(component.name, [])
            component.metadata["dependency_source"] = "both" if len(in_lock) == 2 else "lockfile" if True in in_lock else "manifest"
        return found

    def _dependencies(self, path: Path, data: dict[str, Any]) -> Iterator[tuple[str, str, Any]]:
        """Every dependency as section, name and value. ``[target.'cfg(unix)'.dependencies]`` has the same sections again."""
        for prefix, table in (("", data), *((f"target.{name}.", value) for name, value in _table(data, "target").items())):
            for section in _SECTIONS if isinstance(table, dict) else ():
                for name, value in self.read_table(path, table, section).items():
                    yield f"{prefix}{section}", name, value


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _workspace(folder: Path, manifests: dict[Path, dict[str, Any]]) -> dict[str, Any]:
    """The ``[workspace]`` table that a crate belongs to: its own, or the nearest one above it."""
    return next((table for top in (folder, *folder.parents) if (table := _table(manifests.get(top, {}), "workspace"))), {})


def _inherited(package: dict[str, Any], shared: dict[str, Any], key: str) -> str | None:
    """A value of ``[package]``. ``license.workspace = true`` takes it from the workspace."""
    value = package.get(key)
    if isinstance(value, dict) and value.get("workspace") is True:
        value = shared.get(key)
    return value if isinstance(value, str) else None
