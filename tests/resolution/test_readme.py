"""What a README and the header of a card say about the license."""

from __future__ import annotations

import time

import pytest

from lcc.resolution.readme import licenses_in_readme


def section(body: str, heading: str = "## License") -> list[str]:
    return licenses_in_readme(f"# X\n\n{heading}\n\n{body}\n\n## Contact\n\nx\n")


@pytest.mark.parametrize(
    "heading",
    [
        "## License",
        "## 7. License",
        "## 7.License",
        "## (7) License",
        "## 7: License",
        "**7. License**",
        "## [7. License](#x)",
        "<h2>License</h2>",
        "License\n-------",
    ],
)
def test_headings_of_a_license_section(heading):
    assert section("Under the SSPL-1.0.", heading) == ["SSPL-1.0"]


@pytest.mark.parametrize("heading", ["## 7. License scanning", "## 2024 License changes", "- License\n- Contact", "## Why we left the SSPL License"])
def test_other_headings(heading):
    assert section("The text of this part names the SSPL-1.0.", heading) == []


@pytest.mark.parametrize("heading", ["## License: SSPL-1.0", "## License - SSPL-1.0", "## License – SSPL-1.0", "## License (SSPL-1.0)"])
def test_license_in_the_heading(heading):
    assert "SSPL-1.0" in section("", heading)


@pytest.mark.parametrize(
    "body",
    [
        "MIT or GPL-3.0 (at your option)",
        "Dual licensed under MIT and GPL-3.0",
        "MIT/GPL-3.0 dual license",
        "Licensed under either of\n\n * MIT ([LICENSE-MIT](LICENSE-MIT))\n * GPL-3.0 ([LICENSE-GPL](LICENSE-GPL))\n\nat your option.",
    ],
)
def test_choices(body):
    (found,) = section(body)
    assert set(found.split(" OR ")) == {"MIT", "GPL-3.0"}


@pytest.mark.parametrize(
    "body",
    [
        "MIT and SSPL-1.0, respectively",
        "either MIT or SSPL-1.0, depending on the directory",
        "MIT (client) and SSPL-1.0 (server)",
        "MIT for the client, or SSPL-1.0 for the server",
        "MIT, SSPL-1.0",
    ],
)
def test_splits(body):
    (found,) = section(body)
    assert set(found.split(" AND ")) == {"MIT", "SSPL-1.0"}


@pytest.mark.parametrize(
    ("header", "is_unknown"),
    [("license:", True), ("license: null", True), ("license: ''", True), ("license: []", True), ("license: other", True), ("license: mit", False)],
)
def test_license_of_a_card(header, is_unknown):
    found = licenses_in_readme(f"---\n{header}\npipeline_tag: text-generation\n---\n# M\n")
    assert ("UNKNOWN" in found) is is_unknown


@pytest.mark.parametrize(
    "sentence",
    [
        "This model is licensed for academic use.",
        "Use is subject to the Gemma Terms of Use.",
        "By using it you accept the Acme license.",
        "The weights are released under BUSL.",
        "Commercial use requires permission.",
    ],
)
def test_other_terms_in_the_text_of_a_card_are_unknown(sentence):
    assert licenses_in_readme(f"---\nlicense: mit\n---\n# M\n\n{sentence}\n") == ["MIT", "UNKNOWN"]


def test_limit_in_the_text_of_a_card_is_unknown():
    assert "UNKNOWN" in licenses_in_readme("---\nlicense: mit\n---\n# M\n\nFor research use only.\n")
    # The license itself already has this limit.
    assert "UNKNOWN" not in licenses_in_readme("---\nlicense: cc-by-nc-4.0\n---\n# M\n\nFor non-commercial use only.\n")


@pytest.mark.parametrize(
    "body",
    [
        "Code is MIT. Data is Creative Commons BY-NC 4.0.",
        "MIT. The server is under BUSL.",
        "MIT. Server under ELv2",
        "Code: MIT. Weights: OpenRAIL-M.",
        "MIT, except for the ee folder which is under a commercial license.",
        "MIT. Commercial users must buy a license.",
        "MIT. The server has its own license.",
        "MIT. Additional restrictions apply.",
        "MIT. The plugins are released under the Acme Terms.",
        "MIT. The fonts are licensed separately.",
        "MIT. See LICENSE-EE for the ee folder.",
        "MIT, excluding the assets.",
        "MIT. For companies the terms at https://example.com/terms apply.",
        "MIT for personal use.",
        "MIT, free for non-profits.",
        "MIT. Companies with more than 100 users pay.",
        "MIT. Hosting needs permission.",
        "MIT. Not for resale.",
        "MIT. Ask us before using in production.",
        "MIT. Parts are proprietary.",
        "MIT. Third-party code keeps its license.",
        "MIT. The cloud version is closed source.",
        "MIT. The server is not open source.",
        "MIT. Use in weapons is forbidden.",
        "MIT. Assets may not be redistributed.",
        "MIT (but see TERMS)",
    ],
)
@pytest.mark.parametrize("card", ["", "---\nlicense: mit\n---\n"])
def test_terms_beside_a_license_are_not_dropped(body, card):
    found = licenses_in_readme(f"{card}# X\n\n## License\n\n{body}\n")
    assert found != ["MIT"]
    assert "UNKNOWN" in found or any("CC-BY-NC" in item for item in found)


@pytest.mark.parametrize(
    "body",
    [
        "MIT",
        "MIT License. See LICENSE for details.",
        "This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.",
        "Released under the terms of the MIT license.",
        "MIT. Copyright (c) 2014 Foo.",
        "MIT. Contributions are welcome under the same license.",
        "MIT. Any contribution must be provided under the same license.",
        "MIT. Foo is a trademark of Acme and may not be used for other projects.",
        "MIT\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files "
        '(the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, '
        "distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the "
        "following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the "
        'Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES '
        "OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY "
        "CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE "
        "OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.",
    ],
)
@pytest.mark.parametrize("card", ["", "---\nlicense: mit\n---\n"])
def test_plain_license_section(body, card):
    assert licenses_in_readme(f"{card}# X\n\n## License\n\n{body}\n") == ["MIT"]


@pytest.mark.parametrize("run", ["[a](", "[a](license", "![a](b ", "<a href=", "- ", "- \n", "-\n- ", "a\n=\n", "under the ", "MIT, "])
def test_bad_input_in_a_section_is_read_quickly(run):
    start = time.perf_counter()
    section((run * 200_000)[:200_000])
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize("run", ["<!--a-->", "<!--<a-->", "compatible with general ", "compatible with general\n", "dual-licensed to be compatible with the rust project."])
def test_text_that_is_taken_out_leaves_no_long_blank(run):
    start = time.perf_counter()
    assert section("MIT. " + (run * 200_000)[:400_000])[0] == "MIT"
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize("content", [" " * 200_000, "\n" * 200_000, "a" * 480_000])
def test_long_section_is_read_in_less_than_a_second(content):
    start = time.perf_counter()
    found = section(f"{content}\nSSPL-1.0")
    assert time.perf_counter() - start < 1
    assert found == ["SSPL-1.0"]
