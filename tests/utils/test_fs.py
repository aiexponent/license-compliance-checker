"""File names and folders."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from lcc.utils.fs import find_files, is_excluded, is_license_file


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("LICENSE", True),
        ("License.txt", True),
        ("LICENCE.md", True),
        ("LICENSE-MIT", True),
        ("MIT-LICENSE", True),
        ("UNLICENSE", True),
        ("COPYING.LESSER", True),
        ("NOTICE", True),
        ("LICENSES/MIT.txt", True),
        ("LICENSES/GPL-2.0", True),
        ("LICENSE.third-party", True),
        ("LICENSE-3RD-PARTY.txt", True),
        ("license-mit", True),
        ("LICENSE.pdf", True),
        ("license.docx", True),
        ("COPYING.zip", True),
        ("license.zip", True),
        ("license.tar.gz", True),
        ("license.tmpl", False),
        ("LICENSES/tool.json", False),
        ("LICENSES/README.txt", False),
        ("docs/license-scanning.md", False),
        ("LICENSE_HEADER.txt", False),
        ("license-report.html", False),
        ("docs/notice-period.md", False),
        ("src/copying-files.md", False),
        ("license.properties", False),
        ("license-checker.test.snap", False),
        ("license.py", False),
        ("licenses.json", False),
        ("license_text.py", False),
        ("README.md", False),
        ("package.json", False),
    ],
)
def test_is_license_file(name, expected):
    assert is_license_file(Path(name)) is expected


@pytest.mark.parametrize("pattern", ["sub", "sub/*", "*.json", "sub/a.json", "*/a.json"])
def test_is_excluded(pattern):
    assert is_excluded(Path("/p/sub/a.json"), Path("/p"), [pattern])


@pytest.mark.parametrize("pattern", ["p", "other", "a"])
def test_is_not_excluded(pattern):
    assert not is_excluded(Path("/p/sub/a.json"), Path("/p"), [pattern])


def test_find_files_skips_folders_below_the_root_only(tmp_path):
    root = tmp_path / "node_modules" / "project"
    for name in ("a.txt", "node_modules/b.txt", ".venv/c.txt", "sub/d.txt"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("")
    assert [path.name for path in find_files(root, lambda name: name.endswith(".txt"))] == ["a.txt", "d.txt"]


@pytest.mark.parametrize("name", ["_".join(["ab"] * 82) + ".txt", "license" * 35, "LICENSE-" * 31 + ".x", "-" * 250, "a_" * 120 + "license"])
def test_long_name_is_read_quickly(name):
    start = time.perf_counter()
    is_license_file(Path(name))
    assert time.perf_counter() - start < 0.5
