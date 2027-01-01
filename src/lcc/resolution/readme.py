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

"""What a README says about the license.

Most READMEs say nothing, or repeat the name of the license file. That must not
cause a warning. A README can also set terms that the license file does not have,
such as "non-commercial use only", and then the license is ``UNKNOWN``.
"""

from __future__ import annotations

import re

import yaml

from lcc.policy.expression import is_known_name, is_unresolved, licenses_in, without_compatible
from lcc.policy.names import known_licenses

UNKNOWN = "UNKNOWN"
# Values of ``license:`` in a model or dataset card that do not name a license.
_NO_NAME = frozenset({"other", "unlicensed"})

_FRONT_MATTER = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
# "License", "License & Copyright", "Model License", but not "License scanning" or "Supported licenses".
_LICENSE_TITLE = re.compile(
    r"(?:the )?(?:(?:project|software|code|model|data|dataset|weights|usage|\w+ (?:and|&|/)) )*"
    r"licen[cs](?:e|es|ing)"
    r"(?: (?:info|information|details|notice|terms|agreement|(?:and|&|/) [\w ]+))?",
    re.IGNORECASE,
)
# An underline, or the target of a link: ".. _MIT License: https://..." and "[1]: https://...".
_NO_STATEMENT = re.compile(r"\s*(\S)\1{2,}\s*|\s*(?:\.\.\s+_|\[)[^\]:]+\]?:\s*\S+\s*")
_LICENSE_LINE = re.compile(r"^[\s>*_-]*licen[cs]e[*_ ]*:[*_ ]*(\S.*)$", re.IGNORECASE)
_FILE_POINTER = re.compile(
    r"\b(?:UN)?LICEN[CS]ES?\b(?![ ]+[A-Z])|\b(?:COPYING|NOTICE)\b|\blicen[cs]e[\w-]*\.(?:md|txt|rst)\b|(?i:\blicen[cs]e\s+file\b)"
    r"|(?i:\]\([^)\s]*(?:licen[cs]e|copying)[^)\s]*\))"
)
# "Acme Research License". The words before it must be names, not "See the" or "This Project".
_LICENSE_NAME = re.compile(r"((?:[A-Z][\w.&+-]*[ ]+){1,6})(?:Licen[cs]e|LICEN[CS]E)\b")
_NO_NAME_WORDS = frozenset(
    {"a", "all", "an", "and", "any", "code", "copyright", "dual", "for", "free", "full", "generic", "in", "international"}
    | {"is", "licensed", "main", "model", "of", "open", "or", "our", "please", "project", "public", "read", "released"}
    | {"same", "see", "software", "source", "such", "the", "this", "under", "unported", "view", "with", "your"}
)
_TERMS = re.compile(
    r"non-?\s?commercial"
    r"|\bnot?\s+(?:for\s+)?commercial\s+(?:use|purposes?)"
    r"|\b(?:research|academic|educational|evaluation|personal)(?:\s+(?:use|purposes?))?\s+only\b"
    r"|\bonly\s+for\s+(?:research|academic|educational|evaluation|personal)\b"
    r"|\bnot\s+(?:licensed\s+)?for\s+(?:use\s+in\s+)?production\b"
    r"|\bproprietary\s+(?:licen[cs]e|software)\b",
    re.IGNORECASE,
)
# "Free for commercial and non-commercial use" sets no limit.
_COMMERCIAL_TOO = re.compile(
    r"\bcommercial(?:ly)?\s*(?:,|/|&|and|or|as\s+well\s+as)\s*(?:for\s+)?non-?\s?commercial(?:ly)?"
    r"|\bnon-?\s?commercial(?:ly)?\s*(?:,|/|&|and|or|as\s+well\s+as)\s*(?:for\s+)?commercial(?:ly)?",
    re.IGNORECASE,
)
_CHOICE = re.compile(r"\b(?:or|either|dual|choice|option)\b", re.IGNORECASE)


def licenses_in_readme(text: str) -> list[str]:
    """Return the licenses that a README names, and ``UNKNOWN`` if it has terms that LCC cannot read."""
    licenses: list[str] = []
    is_unclear = False

    card = _FRONT_MATTER.match(text)
    body = text[card.end() :] if card else text
    for value in _card_licenses(card[1]) if card else []:
        if is_unresolved(value) or value.lower() in _NO_NAME:
            is_unclear = True
        else:
            licenses.append(known_licenses().get(value.lower(), value) if is_known_name(value) else f"LicenseRef-{value}")

    for section in _license_sections(body):
        name, is_clear = _read_section(section)
        licenses += [name] if name else []
        is_unclear = is_unclear or not is_clear

    # A license that LCC knows to be restricted explains the words.
    is_restricted = any(re.search(r"-nc\b|noncommercial|research|rail|llama|gemma", name, re.IGNORECASE) for name in licenses)
    if not is_restricted and _TERMS.search(_COMMERCIAL_TOO.sub(" ", body)):
        is_unclear = True
    return [*dict.fromkeys(licenses), *([UNKNOWN] if is_unclear else [])]


def _card_licenses(front_matter: str) -> list[str]:
    try:
        data = yaml.safe_load(front_matter)
    except (yaml.YAMLError, ValueError, RecursionError):
        # The card cannot be read. Its license line still says that there is a license.
        return ["unknown"] if re.search(r"^licen[cs]e\s*:", front_matter, re.MULTILINE) else []
    value = data.get("license") if isinstance(data, dict) else None
    values = value if isinstance(value, list) else [value]
    return [str(item).strip() for item in values if item is not None]


def _license_sections(text: str) -> list[str]:
    """The text below each license heading, and each line such as ``License: MIT``."""
    lines = text.splitlines()
    sections: list[str] = []
    open_level = 0
    in_code = False
    for number, line in enumerate(lines):
        if re.match(r"\s*(?:```|~~~)", line):
            in_code = not in_code
        level, title = (0, "") if in_code else _heading(line, lines[number + 1] if number + 1 < len(lines) else "")
        if level and (not open_level or level <= open_level):
            open_level = level if _LICENSE_TITLE.fullmatch(title) else 0
            if open_level:
                sections.append("")
            continue
        named = _LICENSE_LINE.match(line)
        if open_level:
            sections[-1] += "" if _NO_STATEMENT.fullmatch(line) else f"{line}\n"
        elif named and not in_code:
            sections.append(named[1])
    return sections


def _heading(line: str, next_line: str) -> tuple[int, str]:
    """The level and the title of a Markdown, reStructuredText or HTML heading. Level 0 is not a heading."""
    title = " ".join(re.sub(r"<[^>]+>|[^\w&/ ]|_", " ", re.sub(r"\]\([^)]*\)|^\s*\d+[.)]", " ", line)).split())
    html = re.match(r"\s*<h([1-6])\b", line, re.IGNORECASE)
    marks = re.match(r"\s{0,3}(#{1,6}|={1,6})\s*\S", line)
    if html:
        return int(html[1]), title
    if marks and title:
        return len(marks[1]), title
    if title and re.fullmatch(r"\s*([=\-~^*+\"'`#])\1{2,}\s*", next_line):
        return (1 if "=" in next_line else 2), title
    # A line that holds only the word, such as "LICENSE" or "**License**".
    if re.fullmatch(r"\W*licen[cs](?:e|ing)\W*", line, re.IGNORECASE) and "](" not in line:
        return 6, title
    return 0, ""


def _read_section(section: str) -> tuple[str | None, bool]:
    """Return the license that a section names, and False if the section says something that LCC cannot read."""
    # A badge is a picture. Its text, such as "FOSSA Status", is not a statement.
    section = re.sub(r"\[?!\[([^\]]*)\]\([^)]*\)(?:\]\([^)]*\))?", lambda badge: badge[1] if licenses_in(badge[1]) else "", section)
    text = without_compatible(section)
    found = licenses_in(text)
    rest = text
    for start, end, _ in reversed(found):
        rest = f"{rest[:start]} {rest[end:]}"
    # Without the targets of links, "[the License](https://...)" is only its text.
    words = re.sub(r"\]\([^)]*\)|\]\[[^\]]*\]|https?://\S+", " ", rest)
    has_other_name = any(
        set(re.findall(r"[a-z]+", match[1].lower())) - _NO_NAME_WORDS for match in _LICENSE_NAME.finditer(words)
    )
    # "BSD License" does not say which one. The license file does.
    names = list(dict.fromkeys({"apache": "Apache-2.0"}.get(name, name) for _, _, name in found if name not in {"bsd", "cc"}))
    if not found and not has_other_name:
        return None, _FILE_POINTER.search(section) is not None or not re.search(r"[^\W_]", section)
    if len(names) < 2:
        return (names[0] if names else None), not has_other_name
    between = text[: found[-1][0]]
    return (" OR " if _CHOICE.search(between) else " AND ").join(names), not has_other_name
