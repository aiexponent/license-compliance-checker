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
Detection subsystem interfaces.
"""

from __future__ import annotations

import abc
import codecs
import fnmatch
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from lcc.detection.code import Code
from lcc.models import Component
from lcc.utils.fs import SKIPPED_FOLDERS, find_files, is_excluded

if TYPE_CHECKING:
    from lcc.config import LCCConfig

_Loader = getattr(yaml, "CBaseLoader", yaml.BaseLoader)
# No folder or file that a list names has a longer path. Some systems give an error for one, and it takes long to compare.
LONGEST_PATH = 1000
_CONFLICT = re.compile(r"^(?:<<<<<<<|>>>>>>>)(?: |$)", re.MULTILINE)


class DetectorError(RuntimeError):
    """Raised when a detector encounters an unrecoverable error."""


class Detector(abc.ABC):
    """
    Base class for language-specific detectors.
    """

    name: str
    config: LCCConfig | None

    def __init__(self, name: str) -> None:
        self.name = name
        self.config = None
        # What this detector found but could not read. The scan is not complete then.
        self.problems: dict[tuple[Path, str], None] = {}
        # Lists that LCC cannot read next to another list that it did read.
        self.coverage_warnings: list[str] = []

    def set_config(self, config: LCCConfig) -> None:
        """Set the configuration for this detector."""
        self.config = config

    def reset(self) -> None:
        """Forget the problems of the last project."""
        self.problems = {}
        self.coverage_warnings = []

    def report_problem(self, path: Path, reason: str) -> None:
        """Say that a file could not be read, so that its dependencies are not silently missing."""
        self.problems[(path, reason)] = None

    def find(self, project_root: Path, *names: str, skip: Iterable[str] = (), ignore_case: bool = False) -> list[Path]:
        """The files below ``project_root`` with one of ``names``. A name can have wildcards, such as ``*.csproj``."""
        pattern = re.compile("|".join(map(fnmatch.translate, names)), re.IGNORECASE if ignore_case else 0)
        return self.find_matching(project_root, lambda name: pattern.match(name) is not None, skip=SKIPPED_FOLDERS.union(skip))

    def find_matching(self, project_root: Path, matches: Callable[[str], bool], *, skip: Iterable[str]) -> list[Path]:
        """Every file whose name matches. A folder that cannot be opened is a problem."""

        def report(error: OSError) -> None:
            self.report_problem(Path(error.filename or project_root), error.strerror or str(error))

        exclude = self.config.exclude_patterns if self.config else []
        return list(find_files(project_root, matches, exclude=exclude, skip=skip, on_error=report))

    def report_line(self, path: Path, number: int, text: str) -> None:
        """Say that LCC does not understand a line that can name a package."""
        self.report_problem(path, f"line {number}: LCC cannot tell which package this is: {' '.join(text[:400].split())[:100]}")

    def report_unread_files(self, project_root: Path, *names: str, read: Collection[Path], skip: Iterable[str] = ()) -> None:
        """Name the lists of packages that LCC knows but does not read yet.

        ``read`` holds the folders where LCC did read another list. There it is only a warning.
        """
        for path in self.find(project_root, *names, skip=skip):
            if path.parent in read:
                self.coverage_warnings.append(
                    f"{path.relative_to(project_root).as_posix()}: LCC does not read this kind of file yet. "
                    "Packages that are only in this file are missing from this report."
                )
            else:
                self.report_problem(path, "LCC does not read this kind of file yet, and it found no other list of packages in this folder")

    def read_table(self, path: Path, data: Mapping[str, Any], *keys: str) -> dict[str, Any]:
        """The table at ``keys`` of a manifest. Empty when there is none, and a problem when it is something else."""
        value: Any = data
        for key in keys:
            value = value.get(key)
            if value is None:
                return {}
            if not isinstance(value, dict):
                self.report_problem(path, f'"{".".join(keys)}" is not a table of names and versions')
                return {}
        return dict(value)

    def read_text(self, path: Path, *, errors: str = "strict") -> str | None:
        """The text of a manifest. None, and a problem, when it cannot be read.

        ``errors="replace"`` is for formats with code in them, where a comment may have another encoding.
        """
        try:
            data = path.read_bytes()
            is_utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
            text = data.decode("utf-16" if is_utf16 else "utf-8-sig", errors=errors)
            if not _CONFLICT.search(text):
                return text
            self.report_problem(path, "it has the marks of a merge conflict")
        except OSError as error:
            self.report_problem(path, error.strerror or str(error))
        except UnicodeDecodeError:
            self.report_problem(path, "it is not UTF-8 text")
        return None

    def read_code(self, path: Path, parts: re.Pattern[str]) -> Code:
        """A manifest that is a program. Only its comments may have another encoding than UTF-8."""
        code = Code(self.read_text(path, errors="replace") or "", parts)
        if code.is_too_nested:
            self.report_problem(path, "it has too many brackets inside each other")
            return Code("", parts)
        if "\ufffd" in code.text or "\0" in code.text:
            self.report_problem(path, "it is not UTF-8 text")
        if code.is_open:
            self.report_problem(path, "it has a comment or a text that never ends")
        return code

    def read_json(self, path: Path) -> dict[str, Any] | None:
        """The object in a JSON file. None, and a problem, when it cannot be read."""
        text = self.read_text(path)
        if text is None:
            return None
        try:
            data = json.loads(text)
        except (ValueError, RecursionError) as error:
            self.report_problem(path, f"it is not valid JSON ({error})")
            return None
        if not isinstance(data, dict):
            self.report_problem(path, "it is not a JSON object")
            return None
        return data

    def read_yaml(self, path: Path) -> list[Any] | None:
        """The documents in a YAML file. None, and a problem, when it cannot be read."""
        text = self.read_text(path)
        if text is None:
            return None
        try:
            documents = list(yaml.load_all(text, Loader=_Loader))  # noqa: S506  (the base loader only makes text, lists and maps)
        except (yaml.YAMLError, RecursionError) as error:
            self.report_problem(path, f"it is not valid YAML ({' '.join(str(error).split())[:200]})")
            return None
        if "*" in text and _length(documents) > 10 * len(text) + 100_000:
            self.report_problem(path, "it repeats parts of itself too often")
            return None
        return documents

    def read_toml(self, path: Path) -> dict[str, Any] | None:
        """The content of a TOML file. None, and a problem, when it cannot be read."""
        text = self.read_text(path)
        if text is None:
            return None
        try:
            return tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as error:
            self.report_problem(path, f"it is not valid TOML ({error})")
            return None

    def read_xml(self, path: Path) -> ET.Element | None:
        """The top element of an XML file. None, and a problem, when it cannot be read."""
        try:
            return ET.fromstring(path.read_bytes())
        except OSError as error:
            self.report_problem(path, error.strerror or str(error))
        except (ET.ParseError, ValueError, LookupError, RecursionError) as error:
            self.report_problem(path, f"it is not valid XML ({error})")
        return None

    def _is_excluded(self, path: Path, project_root: Path) -> bool:
        """Check if a path should be excluded based on config patterns."""
        return is_excluded(path, project_root, self.config.exclude_patterns if self.config else [])

    @abc.abstractmethod
    def supports(self, project_root: Path) -> bool:
        """
        Return True if the detector can operate on the project root.
        """

    @abc.abstractmethod
    def discover(self, project_root: Path) -> Sequence[Component]:
        """
        Discover components managed by the ecosystem.
        """


def _length(value: Any) -> float:
    """How long a YAML value is when each "*name" is written out. Without end for a value that holds itself."""
    lengths: dict[int, float] = {}
    opened: set[int] = set()
    rest = [(value, False)]
    while rest:
        item, is_read = rest.pop()
        key = id(item)
        if key in lengths:
            continue
        if not isinstance(item, (dict, list)):
            lengths[key] = len(str(item)) + 1
            continue
        parts = [*item, *item.values()] if isinstance(item, dict) else item
        if is_read:
            lengths[key] = 1 + sum(lengths[id(part)] for part in parts)
        elif key in opened:
            return float("inf")
        else:
            opened.add(key)
            rest.append((item, True))
            rest += [(part, False) for part in parts]
    return lengths[id(value)]


DetectorCollection = Iterable[Detector]


def dependency_depths(
    direct: Iterable[str], children: Mapping[str, Iterable[str]]
) -> tuple[dict[str, int], dict[str, list[str]]]:
    """How far each package is from a direct dependency, and which packages need it."""
    # ``direct`` can be a set, and its order is another one in every run.
    depths = dict.fromkeys(sorted(direct), 0)
    parents: dict[str, list[str]] = {name: [] for name in depths}
    queue = deque(depths)
    while queue:
        current = queue.popleft()
        for child in children.get(current, ()):
            if child not in depths:
                depths[child] = depths[current] + 1
                parents[child] = []
                queue.append(child)
            elif current in parents[child]:
                continue
            parents[child].append(current)
    return depths, parents
