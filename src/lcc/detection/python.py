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
Python ecosystem detector implementation.

A package from git, a URL or a local path is listed, but never looked up on PyPI
by its name: PyPI can have another package under that name.
"""

from __future__ import annotations

import configparser
import os
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import unquote, urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name

from lcc.detection.base import LONGEST_PATH, Detector, dependency_depths
from lcc.detection.setup_py import SetupFile
from lcc.models import Component, ComponentType
from lcc.resolution.assets import NO_REGISTRY_KEY
from lcc.utils.text import word_set

_MANIFESTS = ("pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "poetry.lock")
# The lists that belong to the package of their folder.
_OWN_LISTS = frozenset({"pyproject.toml", "setup.py", "setup.cfg"})
# Lists that LCC does not read yet. The first ones hold more than their manifest, which LCC does read.
_LOCKS_OF_PYPROJECT = ("uv.lock", "pdm.lock", "pylock.toml")
_LOCK_OF_PIPFILE = "Pipfile.lock"
_UNREAD = ("conda-lock.yml", "pixi.toml", "pixi.lock")
_LOCAL_KEYS = ("path", "file", "git", "hg", "svn", "bzr", "url", "workspace")
_LOCAL_LOCK_TYPES = frozenset({"directory", "file", "git", "url"})
# Tools of a conda environment, not dependencies.
_CONDA_TOOLS = frozenset({"python", "pip", "conda", "setuptools", "wheel"})
_PIPFILE_SETTINGS = frozenset({"source", "requires", "scripts", "pipenv", "pipfile"})

_NAME = r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?"
_OPTION = re.compile(r"(--?[A-Za-z][\w-]*)(?:\s*=\s*|\s*)(.*)")
_FILE_OPTIONS = frozenset({"-r", "--requirement"})
_EDITABLE_OPTIONS = frozenset({"-e", "--editable"})
# These say where and how pip looks for packages. They name no package.
_OTHER_OPTIONS = word_set(
    "-c --constraint -i --index-url --pypi-url --extra-index-url --no-index -f --find-links --no-binary --only-binary "
    "--prefer-binary --require-hashes --pre --trusted-host --use-feature --process-dependency-links --allow-external "
    "--allow-unverified --allow-all-external --no-use-wheel --use-wheel --always-unzip -Z --global-option --install-option "
    "--config-settings --no-deps --no-build-isolation --uploaded-prior-to"
)
_URL = re.compile(r"(?:(?:git|hg|svn|bzr)\+[a-z+]+|git|https?|ftp|ssh|file):", re.IGNORECASE)
_ARCHIVE = re.compile(r"\.(?:whl|zip|tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$", re.IGNORECASE)
_LOOSE = re.compile(rf"({_NAME})\s*(?:\[[^\]]*\])?\s*([<>=!~][^;]*)(?:;.*)?")
_CONDA = re.compile(r"(?:[^\s:]+::)?([A-Za-z0-9_][\w.-]*)\s*(.*)")
_Content = TypeVar("_Content")


@dataclass(frozen=True)
class _Need:
    """One package that a list asks for."""

    name: str
    version: str | None = None
    # The range or address as written, when it is not one exact version.
    spec: str | None = None
    in_registry: bool = True
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _Project:
    """The Python package that a folder holds."""

    folder: Path
    name: str | None
    version: str | None

    def is_named_by(self, need: _Need) -> bool:
        """True for a list that asks for its own package, such as ``all = ["myproj[dev]"]``."""
        if not need.in_registry or not self.name or canonicalize_name(need.name) != canonicalize_name(self.name):
            return False
        wanted = f"=={need.version}" if need.version else need.spec
        if not wanted:
            return True
        try:
            # An older or newer release of the same name is another package.
            return bool(self.version) and SpecifierSet(wanted).contains(str(self.version), prereleases=True)
        except InvalidSpecifier:
            return False


class PythonDetector(Detector):
    """
    Detects Python packages from various manifests.
    """

    def __init__(self) -> None:
        super().__init__(name="python")

    def supports(self, project_root: Path) -> bool:
        names = (*_MANIFESTS, *_LOCKS_OF_PYPROJECT, _LOCK_OF_PIPFILE, *_UNREAD)
        return bool(self.find(project_root, *names) or self.requirements_files(project_root) or self.environment_files(project_root))

    def discover(self, project_root: Path) -> Sequence[Component]:
        return _Scan(self, project_root).run()

    def requirements_files(self, project_root: Path) -> list[Path]:
        """requirements.txt, requirements_dev.txt, dev-requirements.txt, requirements.in and requirements/dev.txt."""
        return [
            path
            for path in self.find(project_root, "*.txt", "*.in")
            if "requirements" in path.stem.lower() or "requirements" in path.relative_to(project_root).parts[:-1]
        ]

    def environment_files(self, project_root: Path) -> list[Path]:
        """The files of conda: environment.yml, environment.yaml and environment-dev.yml."""
        return [path for path in self.find(project_root, "*.yml", "*.yaml") if path.name.startswith("environment")]


class _Scan:
    """Everything that is found in one project."""

    def __init__(self, detector: PythonDetector, root: Path) -> None:
        self.detector = detector
        self.root = root
        self.components: dict[tuple[bool, str, str], Component] = {}
        self.direct: set[str] = set()
        self.children: dict[str, list[str]] = {}
        self.projects: dict[Path, _Project] = {}
        self.files_read: set[Path] = set()
        # Lists with at least one package, per folder, and lists that LCC found but could not read.
        self.lists: dict[Path, set[str]] = {}
        self.unread: list[tuple[Path, str]] = []
        # Folders where LCC read all of the list that "dynamic" in pyproject.toml means.
        self.complete: set[Path] = set()

    def run(self) -> list[Component]:
        find = self.detector.find
        tomls = self._read_all("pyproject.toml", self.detector.read_toml)
        configs = self._read_all("setup.cfg", self._read_config)
        setups = self._read_all("setup.py", self._read_setup)
        self._note_projects(tomls, configs, setups)

        for path in self.detector.requirements_files(self.root):
            self._requirements(path)
        for path, setup in setups:
            self._setup(path, setup)
        for path, config in configs:
            self._config(path, config)
        for path, data in tomls:
            self._pyproject(path, data)
        for path in find(self.root, "Pipfile"):
            self._pipfile(path)
        for path in find(self.root, "poetry.lock"):
            self._poetry_lock(path)
        for path in self.detector.environment_files(self.root):
            self._environment(path)

        self._report_unread()
        self._report_unread_files({path.parent for path, _ in tomls})
        self._add_depths()
        return list(self.components.values())

    def _read_all(self, name: str, reader: Callable[[Path], _Content | None]) -> list[tuple[Path, _Content]]:
        return [(path, data) for path in self.detector.find(self.root, name) if (data := reader(path)) is not None]

    # -------------------------
    # Results
    # -------------------------

    def _add(self, path: Path, label: str, need: _Need, source: str | None = None, *, is_direct: bool = True) -> None:
        folder = path.parent
        self.lists.setdefault(folder, set()).add(f"{path.name} {label}")
        if folder.name == "requirements":
            self.lists.setdefault(folder.parent, set()).add(f"{path.name} {label}")
        # "all = ['myproj[dev]']" is the package itself. A requirements file with its name gets it from PyPI, as pip does.
        if path.name in _OWN_LISTS and (project := self.projects.get(folder)) and project.is_named_by(need):
            return
        name = canonicalize_name(need.name)
        version = need.version or "*"
        key = (need.in_registry, name, version)
        if key not in self.components:
            self.components[key] = Component(
                type=ComponentType.PYTHON,
                name=need.name,
                version=version,
                metadata={"sources": [], "project_root": str(self.root)},
            )
        metadata = self.components[key].metadata
        if not need.in_registry:
            metadata[NO_REGISTRY_KEY] = True
        if need.spec and version == "*":
            metadata.setdefault("version_spec", need.spec)
        entry = {"source": source or self._relative(path), "project_root": str(self.root), **need.metadata}
        if need.spec:
            entry["specifier"] = need.spec
        metadata["sources"].append(entry)
        if is_direct:
            self.direct.add(name)

    def _add_depths(self) -> None:
        depths, parents = dependency_depths(self.direct, self.children) if self.children else ({}, {})
        for (_, name, _), component in self.components.items():
            metadata = component.metadata
            in_lock = {str(item["source"]).endswith(".lock") for item in metadata["sources"]}
            is_direct = name in self.direct
            metadata["is_direct"] = is_direct
            metadata["dependency_depth"] = depths.get(name, 0 if is_direct else 1)
            metadata["parent_packages"] = parents.get(name, [])
            metadata["dependency_source"] = "both" if len(in_lock) == 2 else "lockfile" if True in in_lock else "manifest"
            licenses = {item["license"] for item in metadata["sources"] if isinstance(item.get("license"), str)}
            if licenses:
                metadata["licenses"] = sorted(licenses)

    def _report_unread(self) -> None:
        for path, label in self.unread:
            others = self.lists.get(path.parent, set()) - {f"{path.name} {label}"}
            if others:
                self.detector.coverage_warnings.append(
                    f'{self._relative(path)}: LCC could not read all of the list "{label}". '
                    "Packages that are only in that list are missing from this report."
                )
            else:
                self.detector.report_problem(path, f'LCC cannot read the list "{label}", because code or a build tool fills it')

    def _report_unread_files(self, folders_with_pyproject: set[Path]) -> None:
        report, lists = self.detector.report_unread_files, set(self.lists)
        report(self.root, *_LOCKS_OF_PYPROJECT, read=lists | folders_with_pyproject)
        report(self.root, _LOCK_OF_PIPFILE, read=lists | {path.parent for path in self.detector.find(self.root, "Pipfile")})
        report(self.root, *_UNREAD, read=lists)

    def _relative(self, path: Path) -> str:
        return Path(os.path.relpath(path, self.root)).as_posix()

    # -------------------------
    # The project itself
    # -------------------------

    def _note_projects(
        self,
        tomls: list[tuple[Path, dict[str, Any]]],
        configs: list[tuple[Path, configparser.RawConfigParser]],
        setups: list[tuple[Path, SetupFile]],
    ) -> None:
        names: dict[Path, tuple[Any, Any]] = {}

        def note(path: Path, name: Any, version: Any) -> None:
            old_name, old_version = names.get(path.parent, (None, None))
            names[path.parent] = (old_name or name, old_version or version)

        for path, data in tomls:
            for table in (_table(data, "project"), _table(data, "tool", "poetry")):
                note(path, table.get("name"), table.get("version"))
        for path, config in configs:
            version = config.get("metadata", "version", fallback="").strip()
            note(path, config.get("metadata", "name", fallback=None), None if version.startswith(("attr:", "file:")) else version)
        for path, setup in setups:
            note(path, _only(setup.argument("name")), _only(setup.argument("version")))
        for folder, (name, version) in names.items():
            self.projects[folder] = _Project(
                folder, name if isinstance(name, str) else None, version if isinstance(version, str) and version else None
            )

    def _project_of(self, path: Path) -> _Project:
        """The project that holds a file: the nearest folder above it with a package."""
        for folder in path.parents:
            if folder in self.projects:
                return self.projects[folder]
            if folder == self.root:
                break
        return _Project(self.root, None, None)

    def _is_own_folder(self, path: Path, target: str) -> bool:
        """True for ``.`` and for a path to the folder of the project that holds the file."""
        target = unquote(target.removeprefix("file:").removeprefix("//")) or "."
        target = _without_extras(target.split("#")[0]) or "."
        place = os.path.normpath(path.parent / target)
        # pip reads "." from the folder where it runs, which is the folder of the project.
        return os.path.normpath(target) == "." or Path(place) == self._project_of(path).folder

    # -------------------------
    # requirements.txt
    # -------------------------

    def _requirements(self, path: Path) -> None:
        if path in self.files_read:
            return
        self.files_read.add(path)
        text = self.detector.read_text(path)
        for line in _logical_lines(text) if text else ():
            self._requirement_line(path, line, "requirements")

    def _requirement_line(self, path: Path, line: str, label: str, source: str | None = None, **metadata: Any) -> None:
        # Every pattern below is slow on a long run of spaces.
        line = " ".join(line.split())
        # "--hash=..." and other options can follow the package on the same line.
        text = re.split(r"\s+(?=--?[A-Za-z])", line)[0] if not line.startswith("-") else line
        is_editable = False
        option = _OPTION.fullmatch(line) if line.startswith("-") else None
        if option is None and line.startswith("-"):
            self.detector.report_problem(path, f"this line is not a requirement: {line[:100]}")
            return
        if option:
            name, value = option.groups()
            if not name.startswith("--") and len(name) > 2:
                # "-rbase.txt" is the same as "-r base.txt".
                value = f"{name[2:]}{line[len(name) :]}"
                name = name[:2]
            if name in _FILE_OPTIONS:
                self._include(path, _unquoted(value))
                return
            if name in _EDITABLE_OPTIONS:
                is_editable = True
                text = re.split(r"\s+(?=--?[A-Za-z])", value)[0]
            elif name in _OTHER_OPTIONS:
                return
            else:
                self.detector.report_problem(path, f"LCC does not know this option: {line[:100]}")
                return
        text = _unquoted(text)
        need = None if is_editable else _requirement(text)
        if need is None and (is_editable or _is_place(text)):
            if not _URL.match(text) or text.startswith("file:"):
                if self._is_own_folder(path, text):
                    return
            need = _Need(_name_of_place(text), spec=text, in_registry=False)
        if need is None:
            loose = _LOOSE.fullmatch(text)
            if loose is None:
                self.detector.report_problem(path, f"this line is not a requirement: {line[:100]}")
                return
            need = _Need(loose[1], spec=loose[2].strip())
        need = _with(need, requirement=line, **metadata)
        self._add(path, label, need, source)

    def _include(self, path: Path, name: str) -> None:
        if len(name) > LONGEST_PATH:
            self.detector.report_problem(path, f"it includes a file with a very long name: {name[:100]}")
            return
        target = Path(os.path.normpath(path.parent / name))
        if _URL.match(name) or not (target == self.root or self.root in target.parents):
            self.detector.report_problem(path, f"it includes {name}, which is outside the scanned folder")
        elif not os.path.isfile(target):
            self.detector.report_problem(path, f"it includes {name}, which does not exist")
        elif not self.detector._is_excluded(target, self.root):
            self._requirements(target)

    def _included_lists(self, path: Path, names: Any) -> bool:
        """Read the requirements files that a build setting names. False when it names none."""
        names = [names] if isinstance(names, str) else names
        if not isinstance(names, list) or not names:
            return False
        for name in names:
            self._include(path, str(name).strip())
        return True

    # -------------------------
    # setup.py and setup.cfg
    # -------------------------

    def _read_setup(self, path: Path) -> SetupFile | None:
        text = self.detector.read_text(path)
        if text is None:
            return None
        try:
            return SetupFile(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
            self.detector.report_problem(path, f"it is not valid Python 3 ({getattr(error, 'msg', error)})")
            return None

    def _setup(self, path: Path, setup: SetupFile) -> None:
        if not setup.has_call:
            # "setup.py" can also be a normal module inside a package.
            if setup.is_build_script or not (path.parent / "__init__.py").exists():
                self.detector.report_problem(path, "LCC finds no call of setup() in it")
            return
        for label in ("install_requires", "extras_require", "tests_require"):
            texts, is_complete = setup.argument(label)
            for line in (line for text in texts for line in _logical_lines(text)):
                self._requirement_line(path, line, label, section="setup.py")
            if not is_complete:
                self.unread.append((path, label))
            elif label == "install_requires":
                self.complete.add(path.parent)

    def _read_config(self, path: Path) -> configparser.RawConfigParser | None:
        text = self.detector.read_text(path)
        if text is None:
            return None
        # A line without "=" is an error. configparser collects those errors too slowly, so LCC looks for them itself.
        config = configparser.RawConfigParser(strict=False, allow_no_value=True)
        try:
            config.read_string(text)
        except configparser.Error as error:
            self.detector.report_problem(path, f"it is not a valid settings file ({' '.join(str(error).split())[:200]})")
            return None
        broken = next((key for section in config.sections() for key, value in config.items(section) if value is None), None)
        if broken is not None:
            self.detector.report_problem(path, f"it is not a valid settings file (this line has no value: {broken[:100]})")
            return None
        return config

    def _config(self, path: Path, config: configparser.RawConfigParser) -> None:
        # setuptools also takes "install-requires".
        options = {key.replace("-", "_"): value for key, value in config.items("options")} if config.has_section("options") else {}
        extras = config.items("options.extras_require") if config.has_section("options.extras_require") else []
        lists = [(label, options[label]) for label in ("install_requires", "tests_require") if label in options]
        for label, value in [*lists, *(("extras_require", value) for _, value in extras)]:
            value = value.strip()
            if value.startswith("file:"):
                is_read = self._included_lists(path, [name for name in re.split(r"[,\n]", value.removeprefix("file:")) if name.strip()])
            else:
                is_read = not value.startswith("attr:")
                for line in _config_lines(value) if is_read else ():
                    self._requirement_line(path, line, label, section="setup.cfg")
            if not is_read:
                self.unread.append((path, label))
            elif label == "install_requires":
                self.complete.add(path.parent)

    # -------------------------
    # pyproject.toml, Pipfile and poetry.lock
    # -------------------------

    def _pyproject(self, path: Path, data: dict[str, Any]) -> None:
        name = self._relative(path)
        project = _table(data, "project")
        places: dict[str, Any] = {canonicalize_name(key): value for key, value in _table(data, "tool", "uv", "sources").items()}
        groups = {"project.dependencies": project.get("dependencies")}
        groups |= {f"optional.{key}": value for key, value in _table(project, "optional-dependencies").items()}
        groups |= {f"dependency-groups.{key}": value for key, value in _table(data, "dependency-groups").items()}
        tool = _table(data, "tool")
        groups |= {f"tool.{key}.dev-dependencies": _table(tool, key).get("dev-dependencies") for key in ("uv", "rye")}
        groups |= {f"tool.pdm.dev-dependencies.{key}": value for key, value in _table(tool, "pdm", "dev-dependencies").items()}
        groups["tool.flit.metadata.requires"] = _table(tool, "flit", "metadata").get("requires")
        for key, value in _table(tool, "hatch", "envs").items():
            for entry in ("dependencies", "extra-dependencies") if isinstance(value, dict) else ():
                groups[f"tool.hatch.envs.{key}.{entry}"] = value.get(entry)
        for label, lines in groups.items():
            if lines is not None and not isinstance(lines, list):
                self.detector.report_problem(path, f'"{label}" is not a list of packages')
            for line in lines if isinstance(lines, list) else ():
                if isinstance(line, str):
                    self._pyproject_line(path, line, label, f"{name}[{label}]", places)
                elif not (isinstance(line, dict) and "include-group" in line):
                    # {include-group = "test"} repeats another group of the same table.
                    self.detector.report_problem(path, f'"{label}" has an entry that is not a package: {str(line)[:100]}')
        if _table(tool, "pixi"):
            self.unread.append((path, "tool.pixi"))

        poetry = _table(data, "tool", "poetry")
        if poetry.get("dependencies"):
            self.complete.add(path.parent)
        dynamic = project.get("dynamic")
        for key in ("dependencies", "optional-dependencies"):
            if isinstance(dynamic, list) and key in dynamic:
                settings = _table(data, "tool", "setuptools", "dynamic", key)
                named = [settings] if key == "dependencies" else [item for item in settings.values() if isinstance(item, dict)]
                if not [True for item in named if self._included_lists(path, item.get("file"))] and path.parent not in self.complete:
                    self.unread.append((path, f"dynamic {key}"))

        tables = {"tool.poetry.dependencies": poetry.get("dependencies"), "tool.poetry.dev-dependencies": poetry.get("dev-dependencies")}
        for key, group in _table(poetry, "group").items():
            tables[f"tool.poetry.group.{key}"] = group.get("dependencies") if isinstance(group, dict) else None
        for label, table in tables.items():
            self._poetry_table(path, table, label, label)

    def _pyproject_line(self, path: Path, line: str, label: str, source: str, places: Mapping[str, Any]) -> None:
        need = _requirement(line)
        place = places.get(canonicalize_name(need.name)) if need else None
        entries = place if isinstance(place, list) else [place]
        address = next((f"{key}: {item[key]}" for item in entries if isinstance(item, dict) for key in _LOCAL_KEYS if item.get(key)), None)
        if need and address:
            self._add(path, label, _Need(need.name, spec=address, in_registry=False, metadata=need.metadata), source)
        else:
            self._requirement_line(path, line, label, source)

    def _poetry_table(self, path: Path, table: Any, label: str, source: str | None, **metadata: Any) -> None:
        if table is not None and not isinstance(table, dict):
            self.detector.report_problem(path, f'"{label}" is not a table of packages')
        for name, value in table.items() if isinstance(table, dict) else ():
            if name.lower() == "python":
                continue
            # A list holds one entry per platform or Python version.
            for entry in value if isinstance(value, list) else [value]:
                need = self._poetry_need(path, name, entry)
                if need:
                    self._add(path, label, _with(need, **metadata), source)

    def _poetry_need(self, path: Path, name: str, entry: Any) -> _Need | None:
        if not isinstance(entry, dict):
            version, spec = _poetry_version(str(entry))
            return _Need(name, version, spec)
        metadata = {key: entry[key] for key in ("extras", "license") if entry.get(key)}
        if entry.get("markers"):
            metadata["marker"] = entry["markers"]
        address = next((key for key in _LOCAL_KEYS if entry.get(key)), None)
        if address is None:
            version, spec = _poetry_version(str(entry.get("version") or "*"))
            return _Need(name, version, spec, metadata=metadata)
        if address == "path" and self._is_own_folder(path, str(entry["path"])):
            return None
        return _Need(name, spec=f"{address}: {entry[address]}", in_registry=False, metadata=metadata)

    def _pipfile(self, path: Path) -> None:
        data = self.detector.read_toml(path)
        for section, table in data.items() if data else ():
            if section not in _PIPFILE_SETTINGS:
                self._poetry_table(path, table, section, None, section=section)

    def _poetry_lock(self, path: Path) -> None:
        data = self.detector.read_toml(path)
        packages = data.get("package") if data else None
        for package in packages if isinstance(packages, list) else ():
            name, version = package.get("name"), package.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                self.detector.report_problem(path, f"this package has no name or no version: {str(name)[:100]}")
                continue
            kind = _table(package, "source").get("type")
            metadata = {key: package[key] for key in ("license", "category") if isinstance(package.get(key), str)}
            in_registry = kind not in _LOCAL_LOCK_TYPES
            spec = None if in_registry else f"{kind}: {_table(package, 'source').get('url', '')}"
            self._add(path, "packages", _Need(name, version if in_registry else None, spec, in_registry, metadata), is_direct=False)
            self.children[canonicalize_name(name)] = [canonicalize_name(child) for child in _table(package, "dependencies")]

    # -------------------------
    # environment.yml
    # -------------------------

    def _environment(self, path: Path) -> None:
        documents = self.detector.read_yaml(path) or [None]
        if len(documents) > 1:
            self.detector.report_problem(path, "it has more than one document")
        data = documents[0]
        entries = data.get("dependencies") if isinstance(data, dict) else None
        if entries and not isinstance(entries, list):
            self.detector.report_problem(path, '"dependencies" is not a list of packages')
        for entry in entries if isinstance(entries, list) else ():
            if isinstance(entry, dict):
                lines = entry.get("pip")
                if set(entry) != {"pip"} or not (isinstance(lines, list) or not lines):
                    self.detector.report_problem(path, f"LCC cannot read this entry: {str(entry)[:100]}")
                for line in lines if isinstance(lines, list) else ():
                    for part in _logical_lines(str(line)):
                        self._requirement_line(path, part, "pip", section=f"{path.name}[pip]")
                continue
            match = _CONDA.fullmatch(str(entry).strip())
            if match is None:
                self.detector.report_problem(path, f"this line is not a package: {str(entry)[:100]}")
            elif match[1].lower() not in _CONDA_TOOLS:
                version, spec = _conda_version(match[2])
                # PyPI can have another project under the name of a conda package, for example "ffmpeg".
                self._add(path, "dependencies", _Need(match[1], version, spec, in_registry=False, metadata={"channel": "conda"}))


def _table(data: dict[str, Any], *keys: str) -> dict[str, Any]:
    """A table inside ``data``. Empty when it is missing or something else."""
    value: Any = data
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _unquoted(text: str) -> str:
    text = text.strip()
    return text[1:-1] if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'" else text


def _only(argument: tuple[list[str], bool]) -> str | None:
    texts, is_complete = argument
    return texts[0] if is_complete and len(set(texts)) == 1 else None


def _with(need: _Need, **metadata: Any) -> _Need:
    return _Need(need.name, need.version, need.spec, need.in_registry, {**need.metadata, **metadata})


def _logical_lines(text: str) -> Iterator[str]:
    """The lines of a requirements file without comments. A backslash joins a line with the next one."""
    parts: list[str] = []
    for line in [*text.splitlines(), ""]:
        is_comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not is_comment:
            parts.append(line[:-1])
            continue
        whole = re.sub(r"(?:^|\s)#.*", "", "".join([*parts, "" if is_comment else line])).strip()
        parts = []
        if whole:
            yield whole


def _config_lines(value: str) -> list[str]:
    """The requirements in a value of setup.cfg: one in each line, or "a; b" in a single line."""
    lines = list(_logical_lines(value))
    return lines if "\n" in value or not lines or _requirement(lines[0]) else [part.strip() for part in lines[0].split(";") if part.strip()]


def _requirement(text: str) -> _Need | None:
    try:
        requirement = Requirement(text)
    except InvalidRequirement:
        return None
    metadata: dict[str, Any] = {}
    if requirement.marker:
        metadata["marker"] = str(requirement.marker)
    if requirement.extras:
        metadata["extras"] = sorted(requirement.extras)
    if requirement.url:
        return _Need(requirement.name, spec=requirement.url, in_registry=False, metadata=metadata)
    pins = [item.version for item in requirement.specifier if item.operator in {"==", "==="} and not item.version.endswith(".*")]
    return _Need(requirement.name, pins[0] if pins else None, None if pins else str(requirement.specifier) or None, metadata=metadata)


def _is_place(text: str) -> bool:
    """True for a URL, a folder or a package file."""
    path = _without_extras(text.split("#")[0].split(";")[0])
    return bool(_URL.match(text) or text.startswith((".", "~", "git@")) or "/" in path or "\\" in path or _ARCHIVE.search(path))


def _without_extras(text: str) -> str:
    """ "./foo[dev]" is the folder "./foo"."""
    text = text.strip()
    return text.rpartition("[")[0].strip() if text.endswith("]") and "[" in text else text


def _name_of_place(text: str) -> str:
    """The package that a URL or path holds, as far as its text says so."""
    egg = re.search(r"[#&]egg=([\w.-]+)", text)
    if egg:
        return egg[1]
    text = _without_extras(text.split("#")[0].split(" ;")[0])
    path = unquote(urlsplit(text).path if _URL.match(text) else text).replace("\\", "/").rstrip("/")
    last = path.rpartition("/")[2]
    if last.lower().endswith(".whl"):
        return last.split("-")[0]
    if _ARCHIVE.search(last):
        return re.sub(r"-\d.*", "", _ARCHIVE.sub("", last)) or last
    # "repo.git@v1.0" is the repository "repo" at a tag.
    last = (last.split("@")[0] or last).removesuffix(".git")
    return last if last.strip(".") else text


def _poetry_version(text: str) -> tuple[str | None, str | None]:
    """The exact version or the range of a Poetry or Pipfile entry. A plain number is exact."""
    text = text.strip()
    exact = re.fullmatch(r"(?:={2,3}\s*)?v?(\d[\w.!+-]*)", text)
    if exact and not exact[1].endswith("."):
        return exact[1], None
    return None, None if text in {"", "*"} else text


def _conda_version(text: str) -> tuple[str | None, str | None]:
    """The exact version or the range of a conda entry. ``=1.26.0`` is exact, and ``=1.26`` is any 1.26 release."""
    text = text.strip()
    match = re.fullmatch(r"(={0,2})\s*(\d[\w.!+]*)(?:\s*=\s*\S+|\s+\S+)?", text)
    if match and (match[1] != "=" or match[2].count(".") >= 2):
        return match[2], None
    return None, None if text in {"", "*"} else text
