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
from collections.abc import Iterator

import yaml

from lcc.policy.expression import is_known_name, is_unresolved, licenses_in, without_compatible
from lcc.policy.names import known_licenses
from lcc.resolution.ai_model import card_expression
from lcc.resolution.license_text import (
    SPDX_TAG,
    UNKNOWN,
    identify,
    is_license,
    tags_in,
    unread_text,
)
from lcc.resolution.statements import (
    CONTRIBUTION,
    LINK_TARGET,
    UNCLEAR_NAME,
    has_only_known_words,
    join_names,
    names_in,
    points_to_other_file,
)

# Values of ``license:`` in a model or dataset card that do not name a license.
_NO_NAME = frozenset({"other", "unlicensed"})

_FRONT_MATTER = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_KINDS = r"(?:the )?(?:(?:project|software|code|model|data|dataset|weights|usage|\w+ (?:and|&|/)) )*"
# "License", "License & Copyright", "Model License", but not "License scanning" or "Supported licenses".
_LICENSE_TITLE = re.compile(
    rf"{_KINDS}licen[cs](?:e|es|ing)(?: (?:info|information|details|notice|terms|agreement|(?:and|&|/) [\w ]+))?", re.IGNORECASE
)
# "License: SSPL-1.0", "License - SSPL-1.0" and "License (SSPL-1.0)".
_NAMED_TITLE = re.compile(rf"{_KINDS}licen[cs](?:e|es|ing)(?:\s*:|\s+[-\u2013\u2014]+\s|\s*\()\s*(\S.*)", re.IGNORECASE)
# The number of a heading: "7. License", "7.1 License", "(7) License", "7: License".
_NUMBER = re.compile(r"^\(?(?:\d+(?:\.\d+)*(?:[.):]+\s*|\s+)|[a-zA-Z][.)]\s+|[ivxIVX]{2,5}[.)]\s*)")
_LIST_ENTRY = re.compile(r"^\s*(?:[*+-]|\d+[.)])\s")
# An underline, a comment such as "[//]: # (badges)", or the target of a link: ".. _MIT License: https://..." and "[1]: https://...".
_NO_STATEMENT = re.compile(r"\s*\[//\]:\s*#\s*\([^()]*\)\s*|\s*(\S)\1{2,}\s*|\s*(?:\.\.\s+_|\[)[^\]:]+\]?:\s*\S+\s*")
_LICENSE_LINE = re.compile(r"^[\s>*_-]*licen[cs]e[*_ ]*:[*_ ]*(\S.*)$", re.IGNORECASE)
_BADGE = re.compile(r"\[?!\[([^\[\]]*)\]\([^()]*\)(?:\]\([^()]*\))?")
_COMMENT = re.compile(r"<!--[^<]*(?:<(?!!--)[^<]*)*?-->")
_FILE_POINTER = re.compile(
    r"\b(?:UN)?LICEN[CS]ES?\b(?![ ]+[A-Z])|\b(?:COPYING|NOTICE)\b|\blicen[cs]e[\w-]*\.(?:md|txt|rst)\b|(?i:\blicen[cs]e\s+file\b)"
    r"|(?i:\]\([^()\s]{0,300}(?:licen[cs]e|copying)[^()\s]{0,300}\))"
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
    r"|\bcommons?[\s-]+clause\b"
    r"|\bnot?\s+(?:for\s+)?commercial\s+(?:use|purposes?)"
    r"|\b(?:research|academic|educational|evaluation|personal)(?:\s+(?:use|purposes?))?\s+only\b"
    r"|\bonly\s+for\s+(?:research|academic|educational|evaluation|personal)\b"
    r"|\bnot\s+(?:licensed\s+)?for\s+(?:use\s+in\s+)?production\b"
    r"|\bproprietary\s+(?:licen[cs]e|software)\b"
    r"|\b(?:licen[cs]ed|released|available)\s+(?:only\s+)?for\s+(?:research|academic|educational|evaluation|personal)\b"
    r"|\b(?:subject|accept|agree)\s+(?:to\s+)?(?:the|our)\s+(?!terms\b|licen[cs]e\b|following\b|above\b|same\b)[^.\n]{1,60}?\b(?:licen[cs]e|terms)\b"
    r"|\b(?:not|never|cannot|can't|don't)\b[^.\n]{0,60}\b(?:for|in)\s+(?:any\s+)?commercial\s+(?:use|purposes?|products?|applications?)\b"
    r"|\bcommercial\s+(?:users?|use|usage|entities|organi[sz]ations?)\s+(?:must|needs?|requires?|should|have\s+to|is\s+(?:not|prohibited|forbidden))\b",
    re.IGNORECASE,
)
# In a license section, these words point to terms that LCC cannot read.
_OTHER_TERMS = re.compile(
    r"\bexcept(?:ions?|ing)?\b(?!\s+(?:in\s+compliance\s+with|according\s+to)\b)|\bexclud(?:es?|ed|ing)\b|\b(?:other|apart)\s+(?:than|from)\b"
    r"|\bunless\s+(?:\w+\s+)?(?:otherwise|stated|noted|specified|indicated)\b(?!,?\s+(?:agreed|in\s+writing))"
    r"|\b(?:own|separate|different|other|various|additional|special|custom|commercial|enterprise|paid)\s+(?:[\w-]+\s+){0,2}?"
    r"(?:licen[cs](?:es?|ing|ed)|terms|restrictions|conditions|agreements?)\b"
    r"|\b(?:licen[cs]ed|released|distributed)\s+(?:separately|differently|commercially)\b",
    re.IGNORECASE,
)
# A limit for some users or some uses. License texts have these words too, so they only count outside a known text.
_LIMITS = re.compile(
    r"\b(?:needs?|requires?|must|pays?|paid|buy|purchase|subscription|proprietary|closed[ -]source|freeware|shareware|resale|resell|forbidden|prohibited"
    r"|compan(?:y|ies)|non-?profits?|third[ -]part(?:y|ies)|(?:may|can|shall|do(?:es)?|is|are)\s+not|cannot|without\s+(?:\w+\s+)?permission)\b"
    r"|\bnot\s+(?:for|open|free|allowed|permitted|included|covered|licen[cs]ed|under|part)\b"
    r"|\bfor\s+(?:your\s+)?(?:personal|academic|research|individual|internal|private|educational|open[ -]source)\b"
    r"|\b(?:can|do|does|may|must|should|wo|is|are)n?['\u2019]t\b|\bselling\b|\boff[ -]limits\b|\bto\s+train\b|\blimited\s+to\b|\bseats?\b"
    r"|\bfor\s+(?:\w+\s+)?(?:hobby|hobbyists?|evaluation|evaluating|testing|trials?|students?|teaching|non-?production)\b|\bduring\s+the\b|\bas\s+a\s+(?:\w+\s+)?service\b"
    r"|\baffero\b|\bcopyleft\b|\banother\s+(?:\w+\s+)?licen[cs]e\b|\b(?:pro|professional|premium|business|enterprise|commercial|community|paid)\s+(?:edition|version|plan|tier)\b"
    r"|\bask\s+(?:us|me|the)\b|\b(?-i:TERMS|EULA|ADDITIONAL|COMMERCIAL)\b",
    re.IGNORECASE,
)
# Sentences about contributions and about the name of the project set no limit for users.
_NO_LIMIT = re.compile(
    r"\byou\s+may\s+not\s+use\s+this\s+file\s+except\s+in\s+compliance\b|\b(?:contribut\w+|pull\s+requests?|trademarks?|endorse\w*|affiliat\w+)\b",
    re.IGNORECASE,
)
# What may follow "under". "\0" is a license that LCC can read. "A commercial license" and "BUSL" are not in the list.
_UNDER = re.compile(r"\b(?:under|licen[cs]ed\s+(?:as|with|via))\b(?=[\s:*_`\[(\"']*[\w\0])", re.IGNORECASE)
_READABLE = re.compile(
    r"(?:[\W_]|(?:the|a|an|this|that|these|those|its|same|following|above|below|described|as|just|your|choice|versions?|v?[\d.]+|terms?|conditions?|and|or|of|in|any|all|"
    r"either|both|one|two|three|open|source|permissive|dual|original|new|revised|modified|simplified|[234]|clause|bsd|style|version|osi|approved|free|"
    r"software|project|public|standard|liberal|found|href|code|strong|b|i|em)\b)*"
    r"(?:\0|licen[cs]\w*|copying|unlicen[cs]e|terms|conditions|bsd|notice|public\s+domain|copyright|as\b)",
    re.IGNORECASE,
)
# The notice that the Apache License asks for.
_APACHE_NOTICE = re.compile(
    r"unless\s+required\s+by\s+applicable\s+law\s+or\s+agreed\s+to\s+in\s+writing.{0,500}?limitations\s+under\s+the\s+licen[cs]e\.?",
    re.IGNORECASE | re.DOTALL,
)
# "The weights are released under ..." and "Weights: ..." on a model card, right before a license or an unclear name.
_PART_OF_MODEL = re.compile(
    r"\b(?:weights?|models?|data(?:sets?)?|code|checkpoints?)[*_`]*(?:\s+(?:itself|files?))?\s*(?:\bis\b|\bare\b|:)[\s*_`]*"
    r"(?:(?:also|licen[cs]ed|released|distributed|available|provided|published|shared|under|with|a|an|the|terms|of)\b[\s*_`]*){0,8}"
    r"(?:\0|(?P<unclear>(?:BUSL|ELv2|EUPL|CC|(?:Open)?RAIL)\b|(?i:polyform|creative\s+commons|business\s+source|commercial\s+licen[cs]e|custom\s+licen[cs]e)\b))",
    re.IGNORECASE,
)
# "Free for commercial and non-commercial use" sets no limit.
_COMMERCIAL_TOO = re.compile(
    r"\bcommercial(?:ly)?\s*(?:,|/|&|and|or|as\s+well\s+as)\s*(?:for\s+)?non-?\s?commercial(?:ly)?"
    r"|\bnon-?\s?commercial(?:ly)?\s*(?:,|/|&|and|or|as\s+well\s+as)\s*(?:for\s+)?commercial(?:ly)?",
    re.IGNORECASE,
)
# The start of a README often names the license without a heading.
_OPENING = 2000
_ABOUT_LICENSE = re.compile(r"\blicen[cs]|\b[al]?gpl|\b(?:released|distributed|available|published|provided)\s+under\b", re.IGNORECASE)


def licenses_in_readme(text: str) -> list[str]:
    """Return the licenses that a README names, and ``UNKNOWN`` if it has terms that LCC cannot read."""
    licenses: list[str] = []
    is_unclear = False

    card = _FRONT_MATTER.match(text)
    body = _tidy(text[card.end() :] if card else text)
    for value in _card_licenses(card[1]) if card else []:
        if is_unresolved(value) or value.lower() in _NO_NAME:
            is_unclear = True
        else:
            licenses.append(known_licenses().get(value.lower(), value) if is_known_name(value) else card_expression(value))

    # "Creative Commons BY-NC 4.0" is "CC-BY-NC 4.0".
    body = re.sub(r"\bcreative\s+commons\s+(?:cc[\s-]+)?(?=by\b)", "CC-", body, flags=re.IGNORECASE)
    sections, others = _license_sections(body)
    for section in sections:
        names, is_clear = _read_section(section)
        licenses += names
        is_unclear = is_unclear or not is_clear
    licenses += list(_opening_licenses(others, licenses))
    if card and licenses:
        for sentence in re.split(r"\n\s*\n|(?<=[.!?])\s|\n(?=\s*[*+|-])", others):
            if part := _PART_OF_MODEL.search(_without_licenses(LINK_TARGET.sub(" ", sentence))):
                is_unclear = is_unclear or part["unclear"] is not None
                # "Model: Llama 3" is the name of a model here.
                names = [name for name in names_in(sentence) if not card_expression(name).startswith("LicenseRef-")]
                licenses += [name for name in names if not _is_covered(name, licenses)]

    is_unclear = is_unclear or any(not is_license(tag) for tag in tags_in(body) if tag in licenses)

    # A license for research or for non-commercial use explains the words.
    is_restricted = any(re.search(r"-nc\b|non-?commercial|research", name, re.IGNORECASE) for name in licenses)
    if not is_restricted and _TERMS.search(_COMMERCIAL_TOO.sub(" ", body)):
        is_unclear = True
    return [*dict.fromkeys(licenses), *([UNKNOWN] if is_unclear else [])]


def _tidy(text: str) -> str:
    """Make long runs short, so that the patterns below stay fast. They hold no statement."""
    text = re.sub(r"[ \t\f\v\u00a0]{9,}", " " * 8, text.replace("\r\n", "\n"))
    text = re.sub(r"\n(?:[ \t]{0,8}\n){3,}", "\n\n\n", text)
    text = re.sub(r"[A-Za-z0-9.+:/%=&?_#~-]{300,}|\w{300,}", " ", text)
    text = re.sub(r"([^\w\s])\1{9,}", r"\1\1\1\1\1\1", text)
    # Lines with only "-" or other marks.
    text = re.sub(r"[^\w\n]{40,}", lambda marks: f"{marks[0][:20]}{marks[0][-20:]}", text)
    return re.sub(r"[\s-]{40,}", lambda marks: f"{marks[0][:15]}\n\n{marks[0][-15:]}" if "\n" in marks[0] else marks[0], text)


def _short_blanks(text: str) -> str:
    """One blank or empty line for many. Each text that was taken out left one, and a long run of them is slow to read."""
    return re.sub(r"\n\s*\n", "\n\n", re.sub(r"[^\S\n]{2,}", " ", text))


def _card_licenses(front_matter: str) -> list[str]:
    try:
        data = yaml.safe_load(front_matter)
    except (yaml.YAMLError, ValueError, RecursionError):
        # The card cannot be read. Its license line still says that there is a license.
        return ["unknown"] if re.search(r"^licen[cs]e\s*:", front_matter, re.MULTILINE) else []
    if not isinstance(data, dict) or "license" not in data:
        return []
    value = data["license"]
    values = value if isinstance(value, list) else [value]
    # "license:" without a value does not name a license.
    return [str(item).strip() if item is not None else "unknown" for item in values] or ["unknown"]


def _license_sections(text: str) -> tuple[list[str], str]:
    """The text below each license heading, each line such as ``License: MIT``, and all other text."""
    lines = text.splitlines()
    sections: list[str] = []
    others: list[str] = []
    open_level = 0
    in_code = False
    before = ""
    for number, line in enumerate(lines):
        if re.match(r"\s*(?:```|~~~)", line):
            in_code = not in_code
        level, title = (0, "") if in_code else _heading(line, lines[number + 1 : number + 4], before)
        before = line if line.strip() else before
        if level and (not open_level or level <= open_level):
            is_about_license, statement = _license_title(title)
            open_level = level if is_about_license else 0
            if statement and names_in(statement):
                sections += [statement, ""]
            elif is_about_license:
                sections.append(f"{statement}\n")
            continue
        named = _LICENSE_LINE.match(line)
        if open_level:
            sections[-1] += "" if _NO_STATEMENT.fullmatch(line) else f"{line}\n"
        elif named and not in_code:
            sections.append(named[1])
        else:
            others.append("" if in_code else line)
    return sections, "\n".join(others)


def _license_title(title: str) -> tuple[bool, str]:
    """True for the title of a license section, and what the title itself says about the license."""
    plain = " ".join(re.sub(r"[^\w&/ ]|_", " ", title).split())
    if named := _NAMED_TITLE.match(title):
        return True, named[1].rstrip(")")
    if _LICENSE_TITLE.fullmatch(plain):
        return True, ""
    # "SSPL License" is the title and the statement.
    if re.search(r"licen[cs]e", title, re.IGNORECASE) and has_only_known_words(title):
        return True, title
    return False, ""


def _heading(line: str, following: list[str], before: str) -> tuple[int, str]:
    """The level and the title of a Markdown, reStructuredText or HTML heading. Level 0 is not a heading.

    ``following`` has the next lines and ``before`` the last line with text.
    """
    html = re.match(r"\s*<h([1-6])\b", line, re.IGNORECASE)
    marks = re.match(r"\s{0,3}(#{1,6}|={1,6})\s*\S", line)
    title = re.sub(r"<[^<>]+>|\]\([^()]*\)", " ", line).strip(" \t#=*_[]`")
    title = _NUMBER.sub("", title).strip(" \t#=*_[]`")
    if not re.search(r"\w", title):
        return 0, ""
    if html:
        return int(html[1]), title
    if marks:
        return len(marks[1]), title
    if re.fullmatch(r"\s*([=\-~^*+\"'`#])\1{2,}\s*", following[0] if following else ""):
        return (1 if "=" in following[0] else 2), title
    # A line that holds only the word, such as "LICENSE" or "**7. License**". An entry in a list of contents is no heading.
    is_bold = re.fullmatch(r"\s*(\*\*|__).*\1:?\s*", line) is not None
    after = next((item for item in following if item.strip()), "#")
    is_entry = _LIST_ENTRY.match(line) and (_LIST_ENTRY.match(before) or _LIST_ENTRY.match(after) or after.startswith("#"))
    if re.fullmatch(r"\W*licen[cs](?:e|ing)\W*", title if is_bold else line, re.IGNORECASE) and "](" not in line and not is_entry:
        return 6, "License"
    return 0, ""


def _read_section(section: str) -> tuple[list[str], bool]:
    """Return the licenses that a section names, and False if the section says something that LCC cannot read."""
    tags = tags_in(section)
    section = _short_blanks(_COMMENT.sub(" ", SPDX_TAG.sub(" ", section)))
    # A badge is a picture. Its text, such as "FOSSA Status", is not a statement.
    section = _BADGE.sub(lambda badge: badge[1] if licenses_in(badge[1]) else "", section)
    text = _short_blanks(without_compatible(_APACHE_NOTICE.sub(" ", _short_blanks(CONTRIBUTION.sub("\n\n", section)))))
    found = licenses_in(text)
    rest = _without_licenses(text)
    # Without the targets of links, "[the License](https://...)" is only its text.
    words = LINK_TARGET.sub(" ", rest)
    has_other_name = any(
        set(re.findall(r"[a-z]+", match[1].lower())) - _NO_NAME_WORDS for match in _LICENSE_NAME.finditer(words)
    )
    # "BSD License" does not say which one. The license file does.
    names = names_in(text)
    has_other_name = has_other_name or any(name == "cc" for _, _, name in found) or _has_other_terms(text, rest, names)
    if tags and all(_is_covered(name, tags) for name in names):
        return tags, not has_other_name
    if not found and (whole := identify(section, len(section))):
        return [whole.expression], True
    if not found and not has_other_name:
        return [], _FILE_POINTER.search(section) is not None or not re.search(r"[^\W_]", section)
    return [*tags, *([join_names(text, names)] if names else [])], not has_other_name


def _without_licenses(text: str) -> str:
    """``text`` with a ``\\0`` in place of each license that LCC can read."""
    for start, end, _ in reversed(licenses_in(text)):
        text = f"{text[:start]}\0{text[end:]}"
    return text


def _has_other_terms(text: str, rest: str, names: list[str]) -> bool:
    """True when a license section points to terms that LCC cannot read. ``rest`` is ``text`` without the licenses."""
    words = LINK_TARGET.sub(" ", rest)
    if UNCLEAR_NAME.search(words) or _OTHER_TERMS.search(words) or points_to_other_file(text, names):
        return True
    if _sets_limit(words) and _sets_limit(LINK_TARGET.sub(" ", _without_licenses(unread_text(text)))):
        return True
    return any(not _READABLE.match(words, match.end()) for match in _UNDER.finditer(words))


def _sets_limit(text: str) -> bool:
    return any(_LIMITS.search(sentence) and not _NO_LIMIT.search(sentence) for sentence in re.split(r"[.!?]\s|\n\s*\n", text))


def _is_covered(name: str, expressions: list[str]) -> bool:
    """True when one of ``expressions`` has ``name``, or says more, such as "GPL-3.0-only" for "GPL"."""
    name = name.lower()
    words = re.findall(r"[\w.+-]+", " ".join(expressions).lower())
    return any(word == name or word.startswith((f"{name}-", f"{name}+")) for word in words)


def _opening_licenses(text: str, known: list[str]) -> Iterator[str]:
    """Licenses that an SPDX tag or the start of the README names outside a license section."""
    tags = tags_in(text)
    yield from tags
    text = without_compatible(_COMMENT.sub(" ", SPDX_TAG.sub(" ", text[:_OPENING])))
    for sentence in re.split(r"\n\s*\n|(?<=[.!?])\s|\n(?=\s*[*+-]\s)", LINK_TARGET.sub(" ", text)):
        if _ABOUT_LICENSE.search(sentence):
            names = [name for name in names_in(sentence) if not _is_covered(name, [*known, *tags])]
            if names:
                yield join_names(sentence, names)
