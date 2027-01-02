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
Filesystem helpers.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path

from lcc.utils.text import word_set

INSTALLED_PACKAGES = frozenset({"node_modules", "site-packages"})
# Folders that hold tools and installed packages, not the manifests of the scanned project.
SKIPPED_FOLDERS = INSTALLED_PACKAGES | {".git", ".venv", "venv"}

# LICENSE, LICENSE-MIT, COPYING.LESSER, LICENSE.third-party, APACHE-LICENSE, app.LICENSE. Names in capitals can have any ending.
_LICENSE_NAME = re.compile(
    r"(?:.*[-_])?(?:(?:UN)?LICEN[CS]E|COPYING|NOTICE)(?:[-_.](?!(?i:header|template|report|check|scan|policy))[^/]*)?|.*\.LICEN[CS]E", re.DOTALL
)
# "license-scanning.md" is a document. In other spellings, each word must be a file type or belong to a license.
_ANY_CASE_NAME = re.compile(r"(.*?)(?:un)?(?:licen[cs]e|copying|notice)([^a-z].*)?", re.IGNORECASE | re.DOTALL)
_LICENSE_WORDS = word_set(
    "txt md markdown rst adoc html htm rtf odt doc docx pdf "
    "mit x11 expat apache apache2 bsd bsd2 bsd3 isc gpl gpl2 gpl3 gplv2 gplv3 lgpl lgplv2 lgplv3 agpl agplv3 gnu lesser library mpl mpl2 epl cddl "
    "cc cc0 by sa nc nd zlib boost bsl busl sspl elastic psf python ofl sil artistic eupl wtfpl unlicense clause new old only or later "
    "with exception llvm ee enterprise commercial third party thirdparty 3rd 3rdparty v1 v2 v3"
)
# Programs, settings and pictures can have "license" in their name too.
_NO_TEXT = word_set(
    ".py .pyc .pyo .pyi .js .mjs .cjs .ts .jsx .tsx .vue .go .rs .java .kt .scala .c .cc .cpp .h .hpp .rb .cs .php .swift .lua "
    ".pl .sh .bat .ps1 .sql .css .scss .rego .json .yaml .yml .toml .xml .ini .cfg .lock .csv .tsv .map .png .jpg .jpeg .gif "
    ".svg .ico .webp .pdf .docx .zip .gz .about .spdx .nt .ttl .rdf .j2 .tmpl .mustache .ejs .properties .snap"
)
# "LICENSE.pdf" is a license that LCC cannot read. It must not be skipped without a word.
_UNREADABLE = re.compile(r"(?i:(?:UN)?LICEN[CS]E|COPYING)\.(?i:pdf|docx?|odt|zip|(?:tar\.)?gz|tgz)|(?:(?:UN)?LICEN[CS]E|COPYING)\.(?:csv|tmpl)")
# The folder of the REUSE standard: LICENSES/MIT.txt.
_LICENSE_FOLDER = "LICENSES"
LICENSE_FOLDER_TYPES = frozenset({"", ".txt", ".md"})


def iter_files(root: Path, patterns: Iterable[str]) -> Iterator[Path]:
    """
    Yield files matching one of the glob patterns relative to root.
    """

    for pattern in patterns:
        yield from root.glob(pattern)


def is_license_file(path: Path) -> bool:
    """True for LICENSE, LICENSE-MIT, COPYING.txt, NOTICE and similar names. False for code such as ``licenses.py``."""
    name, suffix = path.name, path.suffix.lower()
    is_in_folder = path.parent.name == _LICENSE_FOLDER and not name.upper().startswith("README")
    if _UNREADABLE.fullmatch(name) or (is_in_folder and (suffix in LICENSE_FOLDER_TYPES or suffix[1:].isdigit())):
        return True
    if suffix in _NO_TEXT:
        return False
    if _LICENSE_NAME.fullmatch(name):
        return True
    match = _ANY_CASE_NAME.fullmatch(name)
    words = re.split(r"[-_. ]+", f"{match[1]} {match[2] or ''}".lower()) if match else ["no"]
    return all(word in _LICENSE_WORDS or word.isdigit() or not word for word in words)


def is_notice_file(path: Path) -> bool:
    return path.name.upper().startswith("NOTICE")


def is_excluded(path: Path, root: Path, patterns: Sequence[str]) -> bool:
    """True when ``path`` or a folder above it, below ``root``, matches one of the ``--exclude`` patterns."""
    if not patterns:
        return False
    try:
        relative = path.relative_to(root)
    except ValueError:
        return False
    return any(
        fnmatch.fnmatch(relative.as_posix(), pattern)
        or relative.match(pattern)
        or any(parent.match(pattern) for parent in relative.parents if parent.parts)
        for pattern in patterns
    )


def find_files(
    root: Path,
    matches: Callable[[str], bool],
    *,
    exclude: Sequence[str] = (),
    skip: Iterable[str] = SKIPPED_FOLDERS,
    on_error: Callable[[OSError], None] | None = None,
) -> Iterator[Path]:
    """Yield the files below ``root`` whose name matches, in a fixed order.

    Folder names are compared below ``root`` only, so a project in a folder
    named "build" gives the same result as anywhere else. ``on_error`` gets each
    folder that cannot be opened. The files in it are not in the result.
    """
    skip = frozenset(skip)
    for current, folders, names in os.walk(root, onerror=on_error):
        place = Path(current)
        folders[:] = sorted(name for name in folders if name not in skip and not is_excluded(place / name, root, exclude))
        for name in sorted(names):
            path = place / name
            if matches(name) and not is_excluded(path, root, exclude):
                yield path
