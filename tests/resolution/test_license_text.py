"""A license text is identified only when nothing else is in the file."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from lcc.policy.expression import is_known_license
from lcc.resolution.license_hashes import TEXTS
from lcc.resolution.license_text import identify, is_license, plain_words, word_digest

FOLDER = Path(__file__).parent / "texts"


def text(name: str) -> str:
    return (FOLDER / f"{name}.txt").read_text(encoding="utf-8")


MIT = text("MIT").replace("<year> <copyright holders>", "2024 Jane Doe")
# GNU texts do not say "only" or "or later".
OPEN_QUESTION = {
    f"{name}-only": f"{name}-only OR {name}-or-later" for name in ("AGPL-3.0", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0")
}
# Real terms, but LCC has no known text for them. They need a person.
NOT_KNOWN = {"BUSL-1.1", "Elastic-2.0"}

# A license file can be longer than the license field of a registry.
FILE_LIMIT = 1_000_000


def expression(content: str) -> str | None:
    found = identify(content, FILE_LIMIT)
    return found.expression if found else None


@pytest.mark.parametrize("name", sorted(path.stem for path in FOLDER.glob("*.txt")))
def test_full_texts(name):
    assert expression(text(name)) == (None if name in NOT_KNOWN else OPEN_QUESTION.get(name, name))


@pytest.mark.parametrize("name", sorted(path.stem for path in FOLDER.glob("*.txt") if path.stem not in NOT_KNOWN))
@pytest.mark.parametrize("place", ["before", "middle", "after"])
def test_one_more_sentence_makes_every_text_unknown(name, place):
    lines = text(name).split("\n")
    middle = len(lines) // 2
    extra = "Use in production needs a paid contract."
    parts = {"before": [extra, "", *lines], "middle": [*lines[:middle], "", extra, "", *lines[middle:]], "after": [*lines, "", extra]}
    assert expression("\n".join(parts[place])) is None


def test_hashes_belong_to_the_texts():
    """The stored hashes are made from the SPDX texts. This makes some of them again."""
    checked = set()
    for name, start, count, digest in TEXTS:
        for path in FOLDER.glob(f"{name}*.txt"):
            words = plain_words(path.read_text(encoding="utf-8"))
            first = start.split()
            places = [index for index in range(len(words)) if words[index : index + len(first)] == first]
            if any(word_digest(words[index : index + count]) == digest for index in places):
                checked.add(name)
    assert checked >= {"AGPL-3.0", "Apache-2.0", "CC-BY-4.0", "CC-BY-NC-4.0", "CC0-1.0", "EPL-2.0", "GPL-2.0", "GPL-3.0", "MPL-2.0", "SSPL-1.0", "Unlicense"}


def test_stored_names_are_licenses():
    assert all(is_known_license(name) or is_known_license(f"{name}-only") for name, *_ in TEXTS)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (f"{MIT}\n\n{text('Apache-2.0')}", {"MIT", "Apache-2.0"}),
        (f"{text('Apache-2.0')}\n\n{text('SSPL-1.0')}", {"Apache-2.0", "SSPL-1.0"}),
        (f"{MIT}\n-----\n{text('BSD-3-Clause')}", {"MIT", "BSD-3-Clause"}),
        (f"SPDX-License-Identifier: MIT\n\n{text('SSPL-1.0')}", {"MIT", "SSPL-1.0"}),
    ],
)
def test_every_text_in_one_file_counts(content, expected):
    found = expression(content)
    assert found is not None
    assert set(found.replace("(", "").replace(")", "").split(" AND ")) == expected


@pytest.mark.parametrize(
    "line",
    [
        "Copyright (c) 2024 Jane Doe",
        "Copyright © 2001-2024 Acme, Inc. and contributors. All rights reserved.",
        "Copyright 2024 Jane Doe <jane@example.com> (https://example.com)",
        "(c) 2019, 2020 Müller GmbH",
        "Copyright (c) 2013-present, Facebook, Inc.",
        "Copyright (c) 2024 Jane Doe\nCopyright (c) 2020 John Roe",
        "Copyright (c) 2018-present, Yuxi (Evan) You",
        "Copyright (c) 2014 sindresorhus",
        "Copyright (c) React Training LLC 2015-2019",
        "Copyright (c) 2016 The Python Packaging Authority (PyPA)",
        "(c) 2012 John D. Smith. All rights reserved.",
        "Copyright 2012 Acme,\nJohn Doe",
        "Copyright (c) 2012\n  John Doe",
    ],
)
def test_copyright_lines_with_names(line):
    assert expression(MIT.replace("Copyright (c) 2024 Jane Doe", line)) == "MIT"


@pytest.mark.parametrize(
    "line",
    [
        "Copyright (c) 2024 Acme. Production use needs a paid contract.",
        "Copyright (c) 2024 Acme, not for commercial use",
        "Copyright (c) 2024 Acme. You may not use this at work.",
        "Copyright (c) 2024 Acme (evaluation only)",
        "Copyright 2024 Acme (with Commons Clause)",
        "Copyright 2024 Acme\nCommons Clause v1.0",
        "Copyright 2024 Acme and\nCommons Clause",
        "Copyright 2024 Acme\n2025 Commons Clause",
        "Copyright 2024 Acme (GPL-3.0)",
        "Copyright 2024 Acme, SSPL-1.0",
        "Copyright 2024 Acme, BUSL",
        "Copyright 2024 Acme, [Commons Clause](x.md)",
        "Copyright 2024 Acme. Strictly private",
        "Copyright 2024 Acme. Research Only",
        "Copyright 2024 Acme (Enterprise Edition)",
        "Copyright 2024 Acme (EE)",
        "Copyright 2024 Acme Inc (NC)",
        "Copyright 2024 Acme\nEnterprise Edition",
        "Copyright 2024 Acme, hosting excluded",
        "Copyright 2024 Acme, see EULA.txt",
        "Copyright 2024 Acme\nSee EULA.txt",
        "Copyright 2024 Acme\nhttps://example.com/eula",
        "Portions Copyright Foo, LGPL",
        "Copyright 2024 Acme, Inc., Closed Source",
        "Copyright 2024 Acme, freeware",
        "Copyright 2024 Acme, Non Commercial",
        "Copyright 2024 Acme, Source Available",
        "Copyright 2024 Acme https://example.com/licensing/enterprise",
        "Copyright 2024 Acme (Formerly Free, Now Paid)",
        "Copyright 2024 Acme (Formerly Foo (EE))",
        "Copyright 2024 Acme (formerly GPL-3.0)",
        "Copyright 2024 Acme, Open Source",
        "Copyright 2024 Acme https://acme-angular.dev/license",
    ],
)
def test_terms_on_the_copyright_line(line):
    assert expression(MIT.replace("Copyright (c) 2024 Jane Doe", line)) is None


@pytest.mark.parametrize(
    "content",
    ["", "\n", "Copyright 2024 Acme. All rights reserved.\n", "MIT-like terms\n", "Not MIT\n", "MIT with the Commons Clause\n", "see LICENSE-MIT\n"],
)
def test_text_without_a_license(content):
    assert expression(content) is None


@pytest.mark.parametrize("content", [" " * 200_000, "\n" * 200_000, "a" * 480_000, "_" * 480_000, "Copyright " * 40_000, "MIT " * 100_000, "the gnu general " * 30_000])
def test_long_text_is_read_quickly(content):
    start = time.perf_counter()
    identify(f"{content}\n{MIT}", FILE_LIMIT)
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize(
    ("tag", "expected"),
    [
        ("MIT", "MIT"),
        ("MIT OR Apache-2.0", "MIT OR Apache-2.0"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
        ("GPL-2.0-with-classpath-exception", "GPL-2.0-with-classpath-exception"),
        ("LicenseRef-Acme", "LicenseRef-Acme"),
        ("MIT with additional terms", None),
        ("MIT WITH additional", None),
        ("MIT (evaluation)", None),
        ("MIT + Commons Clause", None),
        ("Acme", None),
    ],
)
def test_tag_must_be_a_license(tag, expected):
    assert expression(f"SPDX-License-Identifier: {tag}\n") == expected


@pytest.mark.parametrize("name", ["Apache-2.0", "AGPL-3.0-only"])
def test_many_copies_of_one_text_are_read(name):
    content = f"{text(name)}\n\n"
    assert expression(content * (FILE_LIMIT // len(content))) == expression(text(name))


def test_text_over_the_limit_is_not_read():
    """A registry can send any text. Below the limit it is read, above it nobody knows the license."""
    below = f"{MIT}{' ' * (200_000 - len(MIT))}"
    assert identify(below).expression == "MIT"
    assert identify(f"{below} ") is None
    assert expression(f"{below} ") == "MIT"
    assert not is_license(f"MIT{' OR MIT' * 30_000}")


@pytest.mark.parametrize("name", ["GPL-3.0", "CC-BY-SA-4.0", "MPL-2.0"])
def test_repeated_start_of_a_text_is_read_quickly(name):
    beginning = next(item[1] for item in TEXTS if item[0] == name)
    start = time.perf_counter()
    assert identify(f"{beginning} " * (FILE_LIMIT // len(f"{beginning} ")), FILE_LIMIT) is None
    assert time.perf_counter() - start < 6
