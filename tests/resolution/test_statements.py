"""A sentence is a choice only when it has one of the known forms. Everything else counts as both licenses, or as unknown."""

from __future__ import annotations

import time

import pytest

from lcc.resolution.statements import (
    join_names,
    names_in,
    points_to_other_file,
    read_statement,
)

CHOICES = [
    "MIT or GPL-3.0 (at your option)",
    "MIT OR GPL-3.0-only",
    "MIT or GPL-3.0 (or later)",
    "MIT, Apache-2.0, or GPL-3.0",
    "MIT/GPL-3.0 dual license",
    "Dual licensed under MIT and GPL-3.0",
    "Dual licensed under MIT and GPL-3.0 (see LICENSE).",
    "Dual-licensed under the MIT license and the GNU General Public License v3.",
    "Licensed under either of Apache-2.0 or MIT at your option.",
    "Licensed under the MIT license or the GPL-3.0.",
    "Licensed under the MIT license or the GNU General Public License, either version 3 of the License, or (at your option) any later version.",
    "Choose between MIT and SSPL-1.0",
    "You may choose between the MIT license and GPL-3.0",
    "MIT or SSPL-1.0, whichever you prefer",
    "[MIT](LICENSE-MIT) or [GPL-3.0](LICENSE-GPL)",
    'Licensed under either of <a href="LICENSE-APACHE">Apache License, Version 2.0</a> or <a href="LICENSE-MIT">MIT license</a> at your option.',
    "JSZip is dual-licensed. You may use it under the MIT license *or* the GPLv3\nlicense. See [LICENSE.markdown](LICENSE.markdown).",
    "Licensed under either of\n\n * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or http://x.y/z)\n * MIT ([LICENSE-MIT](LICENSE-MIT))\n\nat your option.",
    "Dual-licensed to be compatible with the Rust project.\n\nLicensed under the Apache License, Version 2.0 or the MIT license, at your option. "
    "This file may not be copied, modified, or distributed except according to those terms.",
]
SPLITS = [
    "Dual licensed under MIT (version 1.x) and SSPL-1.0 (version 2.x).",
    "Dual licensed: MIT for the library and SSPL-1.0 for the program.",
    "Dual licensed: the library is MIT and the program is SSPL-1.0.",
    "Dual licensed under MIT and SSPL-1.0, the file says which",
    "Dual licensed under both MIT and SSPL-1.0, by folder",
    "All files in this repository are licensed under MIT or SSPL-1.0.",
    "Files are dual licensed under MIT or SSPL-1.0",
    "MIT and SSPL-1.0, respectively",
    "MIT, SSPL-1.0",
    "either MIT or SSPL-1.0, depending on the directory",
    "MIT (client) and SSPL-1.0 (server)",
    "MIT or SSPL-1.0 (MIT for the client)",
    "MIT or GPL-3.0 (version 2.x)",
    "MIT, or for the server SSPL-1.0",
    "MIT until 2025 or SSPL-1.0",
    "MIT or SSPL-1.0 or a commercial license",
    "MIT or SSPL-1.0. The server is under [LICENSE-SSPL](LICENSE-SSPL).",
    "The module is MIT or SSPL-1.0, see LICENSE-EE",
    "MIT or Apache-2.0 and SSPL-1.0",
    "(MIT OR Apache-2.0) AND SSPL-1.0",
    "Use the package under MIT or the module under SSPL-1.0",
]


@pytest.mark.parametrize("text", CHOICES)
def test_choice(text):
    assert " OR " in join_names(text, names_in(text))
    assert " AND " not in join_names(text, names_in(text))


@pytest.mark.parametrize("text", SPLITS)
def test_everything_else_needs_all_licenses(text):
    assert " OR " not in join_names(text, names_in(text))
    assert " OR " not in str(read_statement(text))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("MIT License", "MIT"),
        ("This project is licensed under the MIT License - see the LICENSE file for details", "MIT"),
        ("MIT, see LICENSE-MIT", "MIT"),
        ("MIT License\n\nSee LICENSE-EE", None),
        ("MIT License, see LICENSE.commercial", None),
        ("MIT License. Terms: https://example.com/eula", None),
        ("MIT for the library", None),
        ("The library is MIT. The server is not.", None),
        ("MIT. The server is under BUSL.", None),
        ("BSD", None),
    ],
)
def test_statement_with_one_license(text, expected):
    assert read_statement(text) == expected


@pytest.mark.parametrize("run", ["\n", "\n\n", " ", "\n ", "- ", "\n- ", "( ", "MIT, ", "or ", "- \n"])
def test_bad_input_is_read_quickly(run):
    start = time.perf_counter()
    read_statement("MIT or GPL-3.0 " + (run * 9_000)[:9_000])
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("run", ["LICENSE_+", "LICENSE-a.", "http://.'", "www.a/b'"])
def test_bad_input_for_file_names_and_addresses_is_read_quickly(run):
    start = time.perf_counter()
    points_to_other_file((run * 200_000)[:200_000], ["MIT"])
    assert time.perf_counter() - start < 2
