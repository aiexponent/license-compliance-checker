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

"""Identify a license from the text of a license file.

Nothing may be left over. The whole text of a license must be there, and next to
it only its title, copyright lines, the standard notes of its publisher, or
another license that LCC can identify. Anything else can change the license, such
as "production use needs a contract", and then the answer is None.
"""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

from lcc.policy.expression import (
    Compound,
    Expression,
    ExpressionError,
    License,
    is_known_exception,
    is_known_name,
    is_unresolved,
    licenses_in,
    parse_expression,
)
from lcc.resolution.license_hashes import NOTES, TEXTS
from lcc.resolution.statements import TERMS_ADDRESS, UNCLEAR_NAME, read_statement
from lcc.utils.text import word_set

TEXT_CONFIDENCE = 0.7
STATEMENT_CONFIDENCE = 0.6

_WORD = re.compile(r"\d+(?:\.\d+)*|[^\W\d_]+|\d+")
# The tag ends with its line or with the end of a comment. What comes after it is normal text.
SPDX_TAG = re.compile(r"SPDX-License-Identifier:[ \t]*((?:(?!\*/|-->|#\}|\*\)|[\"'`])[^\r\n])*)", re.IGNORECASE)
# The number or letter of a list item, such as "1." or "(a)". Copies of one text number their items in different ways.
_MARKER = re.compile(r"\((?:\d{1,2}|[a-z]|[ivx]{2,4})\)|(?<![^\s*_>#])(?:\d{1,2}|[a-z]|[ivx]{2,4})[.)](?=[\s*_]|$)", re.IGNORECASE)
_LINK = re.compile(r"<?\bhttps?://[^\s<>]+>?")

# A gap for the name of the holder. ``_RULE_WORDS`` checks what it holds.
_HOLDER = r"((?:[^\W_]+ ){1,12}?)"
_WARRANTY = (
    rf"this software is provided by {_HOLDER}as is and any express or implied warranties including but not limited to the "
    r"implied warranties of merchantability and fitness for a particular purpose are disclaimed in no event shall "
    rf"{_HOLDER}be liable for any direct indirect incidental special exemplary or consequential damages including but not "
    r"limited to procurement of substitute goods or services loss of use data or profits or business interruption however "
    r"caused and on any theory of liability whether in contract strict liability or tort including negligence or otherwise "
    r"arising in any way out of the use of this software even if advised of the possibility of such damage"
)
_BSD_2 = (
    r"redistribution and use in source and binary forms with or without modification are permitted provided that the "
    r"following conditions are met (?:(?:1|a|i) )?redistributions of source code must retain the above copyright notice this "
    r"list of conditions and the following disclaimer (?:and )?(?:(?:2|b|ii) )?redistributions in binary form must reproduce the above "
    r"copyright notice this list of conditions and the following disclaimer in the documentation and or other materials "
    r"provided with the distribution "
)
_BSD_3 = (
    rf"(?:and )?(?:(?:3|c|iii) )?(?:neither the names? of {_HOLDER}(?:nor|or|and) the names of (?:its |any |their |specific |other |project |the )?contributors may be used to|"
    rf"the names? of {_HOLDER}may not be used to) "
    r"endorse or promote products derived from this software without specific prior written permission "
)
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "MIT",
        re.compile(
            r"permission is hereby granted free of charge to any person obtaining a copy of this software and associated "
            r"documentation files the software to deal in the software without restriction including without limitation the "
            r"rights to use copy modify merge publish distribute sublicense and or sell copies of the software and to permit "
            r"persons to whom the software is furnished to do so subject to the following conditions the above copyright "
            r"notice and this permission notice (?:including the next paragraph )?shall be included in all copies or "
            r"substantial portions of the software the software is provided as is without warranty of any kind express or "
            r"implied including but not limited to the warranties of merchantability fitness for a particular purpose and "
            rf"non ?infringement in no event shall {_HOLDER}be liable for any claim damages or other liability whether in an "
            r"action of contract tort or otherwise arising from out of or in connection with the software or the use or "
            r"other dealings in the software"
        ),
    ),
    (
        "ISC",
        re.compile(
            r"permission to use copy modify and (?:or )?distribute this software (?:and its documentation )?for any purpose with or without fee is hereby "
            r"granted provided that the above copyright notice and this permission notice appear in all copies the software "
            rf"is provided as is and {_HOLDER}disclaims? all warranties with regard to this software including all implied "
            rf"warranties of merchantability and fitness in no event shall {_HOLDER}be liable for any special direct indirect "
            r"or consequential damages or any damages whatsoever resulting from loss of use data or profits whether in an "
            r"action of contract negligence or other tortious action arising out of or in connection with the use or "
            r"performance of this software"
        ),
    ),
    (
        "0BSD",
        re.compile(
            r"permission to use copy modify and (?:or )?distribute this software for any purpose with or without fee is hereby "
            rf"granted the software is provided as is and {_HOLDER}disclaims? all warranties with regard to this software including "
            rf"all implied warranties of merchantability and fitness in no event shall {_HOLDER}be liable for any special direct "
            r"indirect or consequential damages or any damages whatsoever resulting from loss of use data or profits whether in an "
            r"action of contract negligence or other tortious action arising out of or in connection with the use or "
            r"performance of this software"
        ),
    ),
    ("BSD-3-Clause", re.compile(_BSD_2 + _BSD_3 + _WARRANTY)),
    ("BSD-2-Clause", re.compile(_BSD_2 + _WARRANTY)),
)

_DATE = r"(?: (?:\d+ )?(?:january|february|june|november|august)(?: \d+)?)?"
_BSD_TITLE = r"(?:the )?(?:{0})(?: license)?"
# A title is the name of one license. "" belongs to any license.
_TITLES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (license_id, re.compile(rf"(?<!\S)(?:{pattern})(?!\S)"))
    for license_id, pattern in (
        ("MIT", r"(?:the )?(?:mit|expat) license(?: (?:mit|expat))?(?: http opensource org licenses mit(?: license)?(?: php)?)?"),
        ("ISC", r"(?:the )?isc license(?: isc)?"),
        ("BSD-3-Clause", _BSD_TITLE.format("bsd 3 clause|3 clause bsd|bsd 3 clause new or revised|new bsd|modified bsd|revised bsd")),
        ("BSD-2-Clause", _BSD_TITLE.format("bsd 2 clause|2 clause bsd|bsd 2 clause simplified|simplified bsd|freebsd")),
        ("BSD", r"(?:the )?bsd license"),
        ("Apache-2.0", rf"(?:the )?apache(?: software)? license(?: version)?(?: v)? 2(?:\.0)?{_DATE}(?: http www apache org licenses)?(?: license 2\.0)?"),
        ("MPL-1.0", r"mozilla public license(?: version)? 1\.0"),
        ("MPL-1.1", r"mozilla public license(?: version)? 1\.1"),
        ("MPL-2.0", r"mozilla public license(?: version)?(?: v)? 2\.0(?: mpl(?: 2\.0)?)?"),
        ("EPL-1.0", r"eclipse public license(?: version)?(?: v)? 1\.0(?: epl(?: 1\.0)?)?"),
        ("EPL-2.0", r"eclipse public license(?: version)?(?: v)? 2\.0(?: epl(?: 2\.0)?)?"),
        *(
            (f"{short}-{version}", rf"(?:the )?gnu {name}general public license(?: {short.lower()})?(?: version)?(?: v)? {number}{_DATE}")
            for short, name, versions in (
                ("AGPL", "affero ", ("3.0",)),
                ("LGPL", "(?:lesser|library) ", ("2.0", "2.1", "3.0")),
                ("GPL", "", ("1.0", "2.0", "3.0")),
            )
            for version in versions
            for number in [re.escape(version).replace(r"\.0", r"(?:\.0)?")]
        ),
        ("CC0-1.0", r"(?:creative commons(?: legal code)? )?cc ?0 1\.0 universal"),
        ("Unlicense", r"(?:the )?unlicense"),
        ("0BSD", r"(?:bsd zero clause license|zero clause bsd|0 ?bsd|bsd 0 clause(?: license)?)(?: 0 ?bsd)?"),
        ("MIT-0", r"mit no attribution(?: license)?(?: mit 0)?"),
        ("Zlib", r"(?:the )?zlib license"),
        ("BSL-1.0", r"boost software license(?: version)? 1\.0(?: august 17 ?th 2003)?"),
        ("BlueOak-1.0.0", r"blue oak model license(?: version)? 1\.0\.0"),
        ("OFL-1.1", r"sil open font license(?: version)? 1\.1(?: 26 february 2007)?"),
        ("Artistic-2.0", r"(?:the )?artistic license 2\.0"),
        ("EUPL-1.2", r"european union public licence v ?1\.2(?: eupl the european union 2007 2016)?"),
        ("SSPL-1.0", r"server side public license(?: version)?(?: v)? 1(?: october 16 2018)?"),
        ("Elastic-2.0", r"elastic license(?: version)?(?: v)? 2\.0(?: url http www elastic co licensing elastic license)?"),
        ("CDLA-Permissive-2.0", r"community data license agreement permissive version 2\.0"),
        ("ODbL-1.0", r"open data commons open database license(?: odbl)?|odc open database license odbl"),
        ("", r"(?:end of )?(?:the )?terms and conditions|creative commons (?:legal code|notice)|(?:the )?licen[sc]e(?: agreement| text)?|preamble"),
    )
)
# Creative Commons titles say all the parts of the ID.
_CC_TITLE = re.compile(
    r"(?<!\S)(?:creative commons )?attribution( non ?commercial)?( share ?alike| no ?deriv(?:ative)?s)? ([1-4]\.0)"
    r"(?: (?:international|unported|generic))?(?: public license)?(?!\S)"
)
_GNU = re.compile(r"(AGPL|LGPL|GPL)-(\d\.\d)")
# SPDX IDs from before "WITH". They are not on the list of names.
_OLD_GNU_NAME = re.compile(r"GPL-2\.0-with-(?:autoconf|bison|classpath|font|GCC)-exception|GPL-3\.0-with-(?:autoconf|GCC)-exception", re.IGNORECASE)

_PART = r"(?:(?:portions|parts|some\s+parts|some\s+contributions)(?:\s+of\s+this\s+(?:work|software|code))?[:,]?(?:\s+(?:are|is))?|(?:original|modified)\s+(?:code|work)|[^\W_]\w*\s+port|port\s+to\s+\w+)\s+"
_COPYRIGHT = re.compile(
    rf"^[\W_]*(?:{_PART})?"
    r"(?:spdx-filecopyrighttext|copyright(?:ed|s)?|\(c\)|\u00a9|all\s+rights\s+reserved)(?!\w)",
    re.IGNORECASE,
)
_HAS_ADDRESS = re.compile(r"\S@\S|https?://")
_RESERVED = re.compile(r"\ball\s+rights\s+(?:are\s+)?reserved\b|\bcopyright(?:ed|s)?\b|\(c\)", re.IGNORECASE)
# An email or web address. "EULA.txt" is a file.
_ADDRESS = re.compile(
    r"<[^<>\s]+>|[^\s()<>\[\],]+@[^\s()<>\[\],]+|@[\w-]+|https?://[^\s)\]]+"
    r"|\b(?:www\.)?[\w-]+(?:\.[\w-]+)*\.(?!(?:txt|md|rst|pdf|docx?|html?)\b)[a-z]{2,}(?:/[^\s)\]]*)?(?=[\s,;)\]>]|$)",
    re.IGNORECASE,
)
_FSF_ADDRESS = re.compile(
    r"\b(?:51 franklin (?:street|st\.?),? (?:suite 500|fifth floor|5th floor)|59 temple place,? (?:- )?suite 330|675 mass ave),? "
    r"(?:boston|cambridge),? ma,?\s+[\d-]+,?(?:\s+usa)?",
    re.IGNORECASE,
)
_AUTHORS_FILE = re.compile(r"[(<]?\bsee\s+(?:the\s+)?(?:AUTHORS|CONTRIBUTORS)\b(?:\.\w+)?(?:\s+file)?[)>]?")
# A full stop that does not end a sentence: "Inc.", "John D. Smith", "et al."
_SHORT_FORM = re.compile(r"\b(?:inc|ltd|co|corp|jr|sr|dr|st|al|gmbh|llc|dept|univ)\.|\b(?:[a-z]\.)+", re.IGNORECASE)
# Shapes of a name that have words in lower case or brackets: the template of the Apache license, "Yuxi (Evan) You",
# "Ulrik "bluss" Sverdrup", "[Encode OSS Ltd](https://...)" and "The pip developers".
_NAME_SHAPES = (
    (re.compile(r"[\[{<](?:yyyy|year|(?:full)?name(?: of (?:the )?copyright (?:owner|holder))?|copyright holders?)[\]}>]", re.IGNORECASE), " "),
    (re.compile(r"\[(\d{4}(?:-\d{4})?)\] \[([^\[\]()]+)\]"), r"\1 \2"),
    (re.compile(r"\[([^\[\]()]+)\]\([^()\s]*\)"), r"\1"),
    (re.compile(r"(?<=[A-Z]\w) \((?:[A-Z][a-z]+|UK|US|USA)\)(?= [A-Z])|(?<=[a-z]) \((?:[A-Z][a-z]+|UK|US|USA)\)(?= [A-Z][a-z])"), " "),
    (re.compile(r"[\"'](\w+)[\"']"), r" and \1 and "),
    (re.compile(r"\bthese people\b"), " "),
    # "Apollo Graph, Inc. (Formerly Meteor Development Group, Inc.)" and "Paul Ganssle (Google)". Any other bracket can hold terms.
    (re.compile(r" \((?:formerly|previously) ([^()]+)\)", re.IGNORECASE), r", \1, "),
    (re.compile(r" \((?:Amazon|Apple|Facebook|Google|IBM|Intel|Meta|Microsoft|Mozilla|NVIDIA|Red Hat)\)"), " "),
)
# "The Python Packaging Authority (PyPA)". The capitals must be the first letters of the words before the bracket.
_SHORT_NAME = re.compile(r" \(([A-Za-z]{2,10})\)")
_GROUP = re.compile(
    r"\b([\w.-]+) (?=(?:(?:project|development|core|open source) )?(?:contributors?|developers?|authors?|maintainers?|team|collaboration)\b)", re.IGNORECASE
)
# Words that set a rule. They are never part of a name.
_RULE_WORDS = word_set(
    "academic allow allowed allows any beta claim clause clauses commercial common commons confidential consent contact contract contracts copies copy damages "
    "distribute distributed distribution eula evaluate evaluation except excluded excludes excluding exclusive express fee fees forbid forbidden free grant "
    "granted granting implied internal agreement liability liable licence licenced licences license licensed licensee licenses "
    "licensing may merchantability modification modifications modified modify must need needed needs no non noncommercial nonfree "
    "not obtain only otherwise paid pay payment permission permissions permit permits permitted private production prohibit "
    "prohibited proprietary provided provides purchase purpose redistribute redistributed redistribution require "
    "required requires restrict restricted restriction restrictions sale see secret sell shall should sublicense subject terms "
    "closed freeware hosting military nonprofit shareware trial unless until use used user users uses using warranties warranty will without written"
)
# Other words for terms, and the address of a page with terms, such as "acme.com/license". "Open Source Project" is part of a name.
_TERMS_ON_LINE = re.compile(
    r"\b(?:affero|copyleft|hippocratic|prosperity|non-?compete|editions?)\b"
    r"|\bopen[ -]source\b(?! (?:projects?|initiative|foundation|contributors?|developers?|authors?|maintainers?|team|community|collective|program|group|labs?)\b)"
    # Angular puts the address of its MIT license on this line.
    r"|\w\.[a-z]{2,}/(?<!//angular\.dev/)(?<!//angular\.io/)[^\s)>\]]*(?:licen[cs]e|terms|eula)",
    re.IGNORECASE,
)
# Words in lower case that are common on a copyright line.
_NAME_WORDS = word_set(
    "a al and at author authors behalf by c collaboration company contributor contributors copyright da dba de del den der developer developers "
    "di et for foundation from fullname group his her holder holders holdings in inc individual its la listed ltd llc maintainer maintainers member "
    "members name names of on or other others owner owners present project projects respective team the their this to university van "
    "von y year years yyyy"
)


# How much text to compare in vain, in lengths of the whole file. A file that only repeats the start of a license
# takes more. It stays unknown, and the scan stays fast.
_IN_VAIN = 20
UNKNOWN = "UNKNOWN"
# A longer license field of a package in a registry is not read. Files have their own limit.
REGISTRY_LIMIT = 200_000


@dataclass(frozen=True)
class Identified:
    """A license expression, how sure the text makes us, and the other ways to read it.

    The GNU texts do not say "only" or "or later", so both are ``readings``.
    """

    expression: str
    confidence: float = TEXT_CONFIDENCE
    readings: tuple[str, ...] = ()


def identify(text: str, limit: int = REGISTRY_LIMIT) -> Identified | None:
    """Identify the license of a file that holds ``text``. A text longer than ``limit`` is not read."""
    if len(text) > limit:
        return None
    tags = tags_in(text)
    licenses, rest = _take_licenses(SPDX_TAG.sub("\n", text))
    if tags and not re.search(r"\w", _LINK.sub("", rest)):
        rest = ""
    statement = read_statement(rest) if rest else None
    if rest and statement is None:
        return None
    if statement and not licenses and not tags:
        return Identified(statement, STATEMENT_CONFIDENCE)
    # A tag or a sentence can say more than the text, such as "GPL-3.0-or-later" or "MIT OR Apache-2.0".
    claims = [*tags, *([statement] if statement and not _is_vague(statement, licenses) else [])]
    claimed = {name for claim in claims for name in re.findall(r"[\w.+-]+", claim)}
    licenses = [name for name in licenses if not any(item == name or item.startswith((f"{name}-", f"{name}+")) for item in claimed)]
    parts = list(dict.fromkeys([*claims, *map(_expression, licenses)]))
    # "SPDX-License-Identifier: MIT (evaluation)" is not a license.
    if not parts or not all(map(is_license, parts)):
        return None
    if len(parts) == 1:
        return Identified(parts[0], TEXT_CONFIDENCE, _readings(licenses))
    joined = " AND ".join(f"({part})" if " " in part else part for part in parts)
    return Identified(joined, TEXT_CONFIDENCE, _readings(licenses))


def tags_in(text: str) -> list[str]:
    """What the lines with ``SPDX-License-Identifier:`` say. This can be any text."""
    return [tag.strip() for tag in SPDX_TAG.findall(text) if tag.strip()]


def is_license(text: str) -> bool:
    """True when ``text`` is a license, or an expression of licenses, that LCC knows."""
    if len(text) > REGISTRY_LIMIT or is_unresolved(text):
        return False
    try:
        terms = _terms(parse_expression(text))
    except ExpressionError:
        return is_known_name(text)
    return all(
        (is_known_name(term.name) or term.name.lower().startswith("licenseref-") or _OLD_GNU_NAME.fullmatch(term.name)) and (not term.exception or is_known_exception(term.exception))
        for term in terms
    )


def _terms(expression: Expression) -> list[License]:
    if isinstance(expression, Compound):
        return [name for term in expression.terms for name in _terms(term)]
    return [expression]


def _is_vague(statement: str, licenses: list[str]) -> bool:
    """True when the text says more than the statement, such as the GPL-3.0 text below "under the GPL"."""
    return any(name.startswith(f"{statement}-") for name in licenses)


def _expression(name: str) -> str:
    return f"{name}-only OR {name}-or-later" if _GNU.fullmatch(name) else name


def _readings(names: list[str]) -> tuple[str, ...]:
    return tuple(f"{name}-{grant}" for name in names if _GNU.fullmatch(name) for grant in ("only", "or-later"))


def unread_text(text: str) -> str:
    """What is left of ``text`` without known license texts, their titles and copyright lines."""
    return _take_licenses(text)[1]


def _take_licenses(text: str) -> tuple[list[str], str]:
    """The licenses whose whole text or title is in ``text``, and the text that is left over."""
    tokens = _tokens(text)
    words = [_plain_word(text[start:end]) for start, end in tokens]
    found: list[str] = []
    used: list[tuple[int, int]] = []
    for name, first, last in _passages(words):
        used.append((tokens[first][0], tokens[last][1]))
        if name:
            found.append(name)

    left: list[str] = []
    text = re.sub(r"\ball\s+rights\s+reserved\b", lambda match: re.sub(r"\s", " ", match[0]), text, flags=re.IGNORECASE)
    # Some packages on PyPI have the text without its line breaks: "The MIT License (MIT)  Copyright (c) 2022 Jane Doe  Permission ...".
    text = re.sub(r"(licen[cs]e|[).]) (?=\s*copyright\b)|() (?=[-*] copyright\b)", r"\1\n", text, flags=re.IGNORECASE)
    position = 0
    for start, end in [*sorted(used), (len(text), len(text))]:
        left.append("\n".join(_without_copyright(text[position:start].splitlines())))
        position = max(position, end)
    rest = "\n\n".join(part for part in left if not _is_title(part, found))
    licenses = list(dict.fromkeys(found))
    if "LGPL-3.0" in licenses and "GPL-3.0" in licenses:
        # The LGPL adds permissions to the GPL, so its files hold both texts.
        licenses.remove("GPL-3.0")
    if "BSD" in licenses:
        licenses.remove("BSD")
        # A bare "BSD License" does not say which one.
        rest = rest if any(name.startswith("BSD-") for name in licenses) else f"{rest}\nBSD License"
    return licenses, rest


def _tokens(text: str) -> list[tuple[int, int]]:
    """Where each word of ``text`` starts and ends. The markers of list items are not words."""
    markers = {match.end() - 1 for match in _MARKER.finditer(text)}
    return [(match.start(), match.end()) for match in _WORD.finditer(text) if match.end() not in markers]


def plain_words(text: str) -> list[str]:
    return [_plain_word(text[start:end]) for start, end in _tokens(text)]


def _plain_word(word: str) -> str:
    word = word.lower()
    return "http" if word == "https" else word


def word_digest(words: list[str]) -> str:
    return hashlib.sha256(" ".join(words).encode()).hexdigest()


def _passages(words: list[str]) -> Iterator[tuple[str, int, int]]:
    """Each known text: its license, or "" for a standard note, and its first and last word."""
    joined = " ".join(words)
    starts = [0]
    for word in words:
        starts.append(starts[-1] + len(word) + 1)
    for name, beginning, count, digest in (*TEXTS, *NOTES):
        position = joined.find(beginning)
        in_vain = 0
        while position >= 0 and in_vain <= _IN_VAIN * len(words):
            first = bisect_right(starts, position) - 1
            if starts[first] == position and word_digest(words[first : first + count]) == digest:
                yield name, first, first + count - 1
            else:
                in_vain += count
            position = joined.find(beginning, position + 1)
    for name, pattern in _PATTERNS:
        for match in pattern.finditer(joined):
            first, last = bisect_right(starts, match.start()) - 1, bisect_right(starts, match.end() - 1) - 1
            # The match must end with a whole word.
            if starts[last + 1] - 1 == match.end() and not any(_RULE_WORDS.intersection(gap.split()) for gap in match.groups() if gap):
                yield name, first, last


def _is_title(text: str, found: list[str]) -> bool:
    """Add the licenses that ``text`` has as titles to ``found``. True when it holds nothing else."""
    for words in ([_plain_word(word) for word in _WORD.findall(text)], plain_words(text)):
        names, rest = _titles(" ".join(words))
        if not rest:
            found += names
            return True
    return False


def _titles(plain: str) -> tuple[list[str], str]:
    names: list[str] = []
    for title in _CC_TITLE.finditer(plain):
        share = "" if not title[2] else "-SA" if title[2].startswith(" share") else "-ND"
        names.append(f"CC-BY{'-NC' if title[1] else ''}{share}-{title[3]}")
    plain = _CC_TITLE.sub(" | ", plain)
    for name, pattern in _TITLES:
        plain, count = pattern.subn(" | ", plain)
        names += [name] if count and name else []
    return names, plain.strip(" |")


def _without_copyright(lines: list[str]) -> Iterator[str]:
    """Leave out copyright lines. A line with any other words than names, years and addresses stays."""
    goes_on: bool | None = False
    for line in lines:
        is_copyright = _COPYRIGHT.match(line) is not None and _is_holder(line)
        # Names go on in the next line only after a comma or "and", below a line with only years, or with a year or an address.
        is_more = goes_on is not False and bool(line.strip()) and _is_holder(line) and (goes_on or _has_more_names(line))
        if not (is_copyright or is_more):
            goes_on = False
            yield line
        elif re.search(r"(?:,|&|\band)\s*$", line) or not re.search(r"[^\W\d_]", _plain_holder(line)):
            goes_on = True
        else:
            goes_on = None


def _has_more_names(line: str) -> bool:
    is_known = re.match(r"\W*\d{4}\b", line) is not None or _HAS_ADDRESS.search(line) is not None
    return is_known or not re.search(r"[^\W\d_]", _plain_holder(line))


def _plain_holder(line: str) -> str:
    """``line`` without the parts that every copyright line can have. Names, years and any other words stay."""
    line = re.sub(rf"(?:^|[;,])[\W_]*{_PART}(?=copyright|\(c\))", " ", line, flags=re.IGNORECASE)
    for pattern, name in _NAME_SHAPES:
        line = pattern.sub(name, line)
    line = _SHORT_NAME.sub(lambda match: " " if _is_short_name(match) else match[0], line)
    line = _ADDRESS.sub(" ", _RESERVED.sub(" ", _AUTHORS_FILE.sub(" ", _FSF_ADDRESS.sub(" ", line))))
    line = re.sub(r"\bfree\s+software\s+foundation\b|\bspdx-filecopyrighttext\b", " ", line, flags=re.IGNORECASE)
    return re.sub(r"[(\[<][\s\d,-]*[)\]>]|\b\d{3}x\b", " ", line)


def _is_short_name(match: re.Match[str]) -> bool:
    capitals = "".join(letter for letter in match[1] if letter.isupper())
    words = re.findall(r"\b[A-Z](?=\w)", match.string[: match.start()])
    return len(capitals) > 1 and "".join(words[-len(capitals) :]) == capitals


def _is_holder(line: str) -> bool:
    """True for a line with only years, names and addresses."""
    return len(line) <= 400 and _has_only_names(line)


# Long files repeat their short lines.
@lru_cache(maxsize=4096)
def _has_only_names(line: str) -> bool:
    if licenses_in(line) or UNCLEAR_NAME.search(line) or TERMS_ADDRESS.search(line) or _TERMS_ON_LINE.search(line):
        return False
    plain = _SHORT_FORM.sub(" ", _plain_holder(line))
    # Words in brackets and a second sentence can say anything: "(with Commons Clause)", "Acme. Strictly private".
    if re.search(r"[()\[\]{}]|[^\W\d_][.!?]\s+[^\W\d]", plain):
        return False
    words = re.findall(r"[^\W\d_]+", plain)
    if any(word.lower() in _RULE_WORDS and word not in {"May", "Will", "Grant"} for word in words):
        return False
    plain = _GROUP.sub("Group ", plain)
    for part in re.split(r"[,;:&/|]|\band\b|\d+", plain):
        words = re.findall(r"[^\W\d]+(?:[-'\u2019.][^\W\d]+)*", part)
        # A name in lower case stands alone, such as "substack". "Acme strictly private" is no name.
        others = [word for word in words if word.islower() and word.isascii() and word not in _NAME_WORDS]
        if others and len([word for word in words if word not in _NAME_WORDS]) > 1:
            return False
    return True
