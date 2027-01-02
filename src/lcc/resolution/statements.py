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

"""Sentences that say which license applies, such as "Dual licensed under MIT or GPL-3.0".

One rule: this module lists what is safe, and everything else is unsafe. Two
licenses are a choice only when every sentence has one of the few forms below,
and nothing else stands in it. "MIT or GPL-3.0, by folder" and "All files are MIT
or GPL-3.0" have other words, so both licenses count.
"""

from __future__ import annotations

import re

from lcc.policy.expression import licenses_in
from lcc.policy.names import GNU_FAMILIES
from lcc.utils.text import word_set

# The words of a text that only names licenses. With one of the forms below it can be a choice. Without, all licenses count.
_WORDS = word_set(
    "a an the this these that it its is are be and or of under in to with for as by at via all both either two one dual "
    "dually double multi licensed licenced licensing license licence licenses licences released distributed available "
    "provided published offered made issued covered terms conditions following version v project software library "
    "package program crate gem module repository repo work code source sourcecode you we i your our may can choose "
    "pick select choice option which whichever between them use see file files full text details information more "
    "please refer found copy copying read open md txt rst root included public holder holders copyright"
)
LINK_TARGET = re.compile(r"\]\([^()\s]{0,1000}\)|\]\[[^\[\]]{0,200}\]|<?https?://[^\s)>]+>?|`")
_HTML_LINK = re.compile(r"<a\s+href=[\"']?([^\s\"'<>]{1,500})[\"']?\s*>([^<>]{1,300})</a>", re.IGNORECASE)
_HTML_TAG = re.compile(r"</?(?:a|b|i|p|br|em|sub|sup|div|span|strong|ul|ol|code)(?:\s[^<>]{0,300})?/?>", re.IGNORECASE)
# A web page with other terms, such as https://example.com/eula.
TERMS_ADDRESS = re.compile(r"(?:https?://|www\.)[^\s)>\]/]{1,300}/(?:[^\s)>\]]{0,1000}/)?(?:eula|terms|commercial|pricing|licensing)\b[^\s)>\]]*", re.IGNORECASE)
# "LICENSE-MIT" and "LICENSE.txt" are files next to the README.
_FILE = re.compile(r"(?<![\w/.-])(?:\./)?(?:UN)?(?:LICEN[CS]E|COPYING)(?:[-._](\w[\w.+-]*))?(?![\w/])")
_FILE_LOWER = re.compile(
    r"(?<![\w/.-])(?:\./)?(?:un)?(?:licen[cs]e|copying)[-._]"
    r"((?:[\w+-]{1,255}\.){0,20}(?:md|txt|rst|html|pdf)|mit|apache|bsd|gpl|ee|commercial|enterprise)(?![\w/-])",
    re.IGNORECASE,
)
_FILE_TYPES = frozenset({"md", "markdown", "txt", "rst", "html", "adoc", ""})
# "Depending on the directory" splits the project. These words leave the choice to the user.
_USER_DECIDES = re.compile(
    r",?\s*\bdepending\s+on\s+(?:your\s+(?:needs?|preferences?|choice|requirements?)"
    r"|(?:which|what)\s+(?:licen[cs]e|one)?\s*(?:best\s+)?(?:fits|suits|you\s+(?:prefer|need|like))"
    r"(?:\s+(?:you|your\s+(?:project|needs?)))?(?:\s+(?:better|best))?)",
    re.IGNORECASE,
)
# The paragraph that most Rust projects have, and two fixed sentences of older ones. They repeat the license and add nothing.
CONTRIBUTION = re.compile(
    r"(?:\n\s*#+\s*contribut\w+\s*\n+|\n\s*contribut\w+\s*\n[-=~]+\s*)?\s*unless\s+you\s+explicitly\s+state\s+otherwise,?\s+"
    r"any\s+contribution\s+(?:you\s+)?(?:intentionally\s+)?submit(?:ted)?\b.{0,400}?\bwithout\s+any\s+additional\s+terms\s+or\s+conditions\.?"
    r"|\bthis\s+file\s+may\s+not\s+be\s+copied,\s+modified,\s+or\s+distributed\s+except\s+according\s+to\s+those\s+terms\."
    r"|\bdual-licensed\s+to\s+be\s+compatible\s+with\s+the\s+rust\s+project\.",
    re.IGNORECASE | re.DOTALL,
)
_STATEMENT_LIMIT = 10_000
_SENTENCE_LIMIT = 800
_LONG_WORD = re.compile(r"\S{500}")
_ITEM = r"(?:[*+-]|\d+[.)])\s+"

# The forms read a sentence as a row of small words, each with a space after it. A capital letter is a token:
# N0, N1 are licenses, F is a file with the text of one of them, L starts a list item.
_NOUN = r"(?:project|software|library|package|crate|gem|module|program|tool|framework|plugin|repository|repo|work|(?:source )?code) "
# "This project is", "JSZip is". P is a word that can only be the name of a project.
_SUBJECT = rf"(?:(?:(?:this|the|our) {_NOUN}|P |it )(?:is |are |may be |can be )(?:also )?)?"
_LEAD = (
    r"(?:(?:dual|dually|double|multi|triple|licensed|licenced|released|distributed|available|provided|published|offered|made|used|"
    r"under|with|as|you|may|can|use|choose|pick|select|between|from|either|one|any|of|these|two|following|your|choice|option|at|to|is|"
    r"the|a|an|this|it|terms|conditions|licen[cs]es?|,) |and conditions )*?"
)
_NAME = r"(?:(?:the|a|an) )?(?:terms (?:and conditions )?of (?:the )?)?N\d+ (?:(?:public )?licen[cs]es? )?"
_JOIN = r"((?:L |, |/ |or |and |either )+)"
_FILES = r"(?:the )?F (?:files? )?(?:(?:, |and |or |/ )+(?:the )?F (?:files? )?)*"
_POINTER = (
    rf"(?:please )?(?:see|refer to|read|check|found in|in|as found in) (?:also )?{_FILES}"
    r"(?:for (?:the )?(?:more |full |further )?(?:licen[cs]e )?(?:details|information|info|text|terms) )?"
)
_TAIL = (
    r"(?:,? ?\( at your (?:own )?(?:option|choice) \) |,? ?(?:at )?your (?:own )?(?:option|choice) |,? ?\( dual licen[cs]ed? \) |,? ?dual licen[cs](?:ed?|es|ing) "
    r"|,? ?\( ?whichever you (?:prefer|like|want) \) |,? ?whichever you (?:prefer|like|want) |,? ?as you (?:prefer|like|wish) |L )"
)
_LICENSES = re.compile(
    rf"{_SUBJECT}{_LEAD}(?P<names>L {_NAME}|{_NAME})(?:(?:L |, |/ |or |and |either )+{_NAME})*{_TAIL}*(?:(?:, |- )?(?:\( )?{_POINTER}(?:\) )?)?"
)
_BETWEEN = re.compile(rf"N(\d+) (?:(?:public )?licen[cs]es? )?{_JOIN}(?=(?:(?:the|a|an) )?(?:terms (?:and conditions )?of (?:the )?)?N(\d+) )")
# Sentences without a license that change nothing.
_NEUTRAL = re.compile(
    rf"{_SUBJECT}(?:dual|dually|double|multi) licen[cs]ed "
    rf"|{_POINTER}"
    r"|(?:you|users) (?:may|can) (?:choose|pick|select|use) (?:either|one|any|whichever) (?:one )?(?:of (?:them|(?:the|these) (?:two )?licen[cs]es) |licen[cs]e )?"
    r"(?:,? ?at your (?:option|choice) |you (?:prefer|like|want) )?"
    rf"|(?:you|users) (?:may|can) use (?:it|(?:this|the) {_NOUN})under (?:the )?(?:terms of )?(?:either|any|one) (?:one )?(?:of (?:the|these) )?licen[cs]es? "
    r"|at your (?:option|choice) "
)
_DUAL = re.compile(r"\b(?:dual|dually|double|multi|triple|choose|pick|select|choice|option)\b")
_ONE_OF = re.compile(r"\b(?:either|one of|any of|whichever)\b")
# The version of a GNU license, after its name. It is no choice between licenses.
_GNU_VERSION = (
    r"(?:(?:public )?licen[cs]e )?(?:as published by the free software foundation )?(?:, )?"
    r"(?:either version [\d.]+ (?:of the licen[cs]e )?(?:, )?or (?:, )?(?:\( )?at your option (?:\) )?(?:, )?any later version "
    r"|(?:\( )?(?:or )?(?:\( )?(?:at your option (?:\) )?(?:, )?)?(?:any )?(?:later|newer|above|higher)(?: versions?)? (?:\) )?"
    r"|\( (?:version |v )?[\d.]+ \) |(?:version |v )[\d.]+ )"
)


# Names of licenses and terms that do not say which version or which terms. ``licenses_in`` cannot read them.
UNCLEAR_NAME = re.compile(
    r"\b(?:BUSL|BSL|OFL|ELv?2?|EUPL|EULA|CDDL|CPAL|CeCILL|OSL|RPL|RSAL(?:v2)?|FSL|PPL|CC[ -]?BY[\w .-]*|(?:Open)?RAIL(?:\+\+)?(?:-[A-Z]+)?|BigScience|BigCode)\b"
    r"|\b(?i:poly\s?form|common\s?s?\s+clause|fair\s+source|functional\s+source|business\s+source|source[ -]available|creative\s+commons)\b"
)


def names_in(text: str) -> list[str]:
    """Each license that ``text`` names, once. ``BSD`` and ``CC`` do not say which license, so they are left out."""
    return _full_names(licenses_in(text))


def _family(name: str) -> str:
    # "GPL" has no single ID, so it stays. "Apache" in a statement is the Apache License 2.0.
    return "Apache-2.0" if name == "apache" else name.upper() if name in {*GNU_FAMILIES, "sspl"} else name


def _full_names(found: list[tuple[int, int, str]]) -> list[str]:
    names = dict.fromkeys(_family(name) for _, _, name in found if name not in {"bsd", "cc"})
    # The link of "[GPL-3.0](LICENSE-GPL)" names the same license again, without its version.
    versioned = {name.lower().split("-")[0] for name in names if "-" in name}
    return [name for name in names if name.lower() not in versioned]


def read_statement(text: str) -> str | None:
    """The license of a text that only states a license. None when the text says anything else."""
    # A statement is short. This also keeps very long input away from the patterns.
    if len(text) > _STATEMENT_LIMIT or _LONG_WORD.search(text):
        return None
    names = names_in(text)
    if not names or any(name in {"bsd", "cc"} for _, _, name in licenses_in(text)):
        return None
    sentences = _sentences(text, names)
    if all(map(_is_safe, sentences)):
        return join_names(text, names)
    # Words such as "for the library" say that there are parts. Then all the licenses count, and one alone is not enough.
    if len(names) == 1 or any(_unknown_words(sentence) for sentence in sentences):
        return None
    return " AND ".join(names)


def has_only_known_words(text: str) -> bool:
    """True for "SSPL License" or "License MIT": it names a license, and every other word belongs to a statement."""
    names = names_in(text)
    return bool(names) and len(text) <= _SENTENCE_LIMIT and not any(map(_unknown_words, _sentences(text, names)))


def join_names(text: str, names: list[str]) -> str:
    """Join ``names`` with OR when ``text`` offers them as a choice. In doubt, both count."""
    # A choice is one or two short sentences. Long text can hold anything.
    is_short = len(text) <= _STATEMENT_LIMIT and not _LONG_WORD.search(text)
    operator = "OR" if len(names) > 1 and is_short and _is_choice(_sentences(text, names), len(names)) else "AND"
    return f" {operator} ".join(names)


def _sentences(text: str, names: list[str]) -> list[str]:
    """The sentences of ``text`` in the small words that the forms read."""
    # Long runs of spaces and empty lines say nothing, and they make the patterns slow.
    text = re.sub(r"\n[^\S\n]?(?:\n[^\S\n]?)+", "\n\n", re.sub(r"[^\S\n]+", " ", text))
    text = _HTML_TAG.sub(" ", _HTML_LINK.sub(r"[\2](\1)", text))
    text = _USER_DECIDES.sub(" ", LINK_TARGET.sub(" ", TERMS_ADDRESS.sub(" \3 ", CONTRIBUTION.sub("\n\n", text))))
    found = licenses_in(text)
    for start, end, name in reversed(found):
        # A file name such as "LICENSE-MIT" names a license too. It stays a file.
        if not re.search(r"(?:LICEN[CS]E|COPYING)[-._][\w.+-]*$", text[:start], re.IGNORECASE):
            # A find can end inside a bracket: "GPL (version 3)".
            is_open = text[start:end].count("(") > text[start:end].count(")")
            text = f"{text[:start]} \0{_number(name, names)}\0 {text[end + (is_open and text[end : end + 1] == ')') :]}"
    for pattern in (_FILE, _FILE_LOWER):
        text = pattern.sub(lambda match: " \2 " if _is_text_of(match[1] or "", names) else " \3 ", text)
    # A list with one license per line belongs to the sentence before it, and so does a last "at your option".
    text = re.sub(rf"\s*\n\s*{_ITEM}(?=[^\w\n]*(?:the\s+)?\0)", " \1 ", text)
    text = re.sub(r"\s*\n\s*(?=at your (?:option|choice)\b)", " ", text, flags=re.IGNORECASE)
    # "Licensed under either of:" goes on in the list, and a line of "=====" is no text.
    text = re.sub(r":\s*(?=\x01)", " ", re.sub(r"^\W*([=~^-])\1{2,}\s*$", "", text, flags=re.MULTILINE))
    parts = re.split(rf"[.!?:](?=\s|$)|\n\s*\n|\n(?=\s*{_ITEM})", text)
    gnu = [index for index, name in enumerate(names) if name.lower().split("-")[0] in GNU_FAMILIES]
    return [row for part in parts if (row := _row(part, gnu))]


def points_to_other_file(text: str, names: list[str]) -> bool:
    """True for LICENSE-EE or LICENSE.commercial: a license file, but not of one of ``names``."""
    files = [*_FILE.finditer(text), *_FILE_LOWER.finditer(text)]
    return any(not _is_text_of(match[1] or "", names) for match in files) or TERMS_ADDRESS.search(text) is not None


def _number(name: str, names: list[str]) -> str:
    """The place of ``name`` in ``names``. "x" is a name that does not say which license it is, such as ``BSD``."""
    full = _family(name)
    same = [index for index, other in enumerate(names) if other == full or other.lower().split("-")[0] == name.lower()]
    return str(same[0]) if same else "x"


def _is_text_of(suffix: str, names: list[str]) -> bool:
    """True for the file of one of ``names``, such as LICENSE-MIT or LICENSE-APACHE.txt, and for a plain LICENSE.txt."""
    words = [word for word in re.split(r"[-._]", suffix.lower()) if word not in _FILE_TYPES and not word.isdigit()]
    known = {part for name in names for part in name.lower().split("-")}
    known |= {"boost"} if "BSL-1.0" in names else set()
    return all(word.rstrip("0123456789v") in known or word in known for word in words)


def _row(sentence: str, gnu: list[int]) -> str:
    """``sentence`` as tokens with a space after each, or "" when it has no words. ``gnu`` are the numbers of GNU licenses."""
    project = re.match(r"\W*(?:\[?[`*_]+)?([\w.+-]+)[`*_\]]*\s+(?:is|are)\b", sentence)
    # Only a spelling that is no normal word, such as "JSZip". "Server" can be a part of the project.
    if project and re.search(r"[a-z\d][A-Z]|[A-Z]{2}[a-z]|\w\.\w|[a-z]\d", project[1]) and "\0" not in project[0]:
        sentence = f"\4{sentence[project.end(1) :]}"
    found = re.findall(r"\0\w+\0|[\x01-\x04]|[^\W_]+(?:['\u2019][^\W_]+)?|[(),;/&+|=]", sentence)
    marks = {"\1": "L", "\2": "F", "\3": "X", "\4": "P", "&": "and"}
    tokens = [f"N{token.strip(chr(0))}" if token[0] == "\0" else marks.get(token, token.lower()) for token in found]
    if not any(token[0].isalnum() for token in tokens if token != "L"):
        return ""
    row = re.sub(r"(?<=\d) (?=\d)", ".", " ".join(tokens)) + " "
    for index in gnu:
        row = re.sub(rf"(N{index} ){_GNU_VERSION}", r"\1", row)
    # "MIT license ([LICENSE-MIT](LICENSE-MIT) or https://...)" is one name.
    row = re.sub(r"(N\d+ )((?:licen[cs]e )?)(?:, )?\( (?:(?:\1|F |or |and |at |see |the |licen[cs]es? |, ))*\) ", r"\1\2", row)
    return re.sub(r"(N\d+ )(?:\1)+", r"\1", row)


def _unknown_words(row: str) -> set[str]:
    return {token for token in row.split() if token[0].isalpha() and token[0] not in "NFLP"} - _WORDS


def _is_safe(row: str) -> bool:
    return len(row) <= _SENTENCE_LIMIT and (_LICENSES.fullmatch(row) or _NEUTRAL.fullmatch(row)) is not None


def _is_choice(rows: list[str], count: int) -> bool:
    """True when the sentences say that one of the ``count`` licenses is enough."""
    if not all(map(_is_safe, rows)):
        return False
    is_dual = any(_DUAL.search(row) for row in rows)
    for row in rows:
        if "N" not in row:
            continue
        # "MIT or Apache-2.0. SSPL-1.0." says something else about one of the licenses.
        if len(set(re.findall(r"N\d+", row))) < count:
            return False
        joins = [join for first, join, second in _BETWEEN.findall(row) if first != second]
        words = [set(re.findall(r"\b(?:and|or)\b", join)) for join in joins]
        every = set().union(*words)
        # "MIT, Apache-2.0 or GPL-3.0", or "Dual licensed under MIT and GPL-3.0", "MIT/GPL-3.0 dual license".
        is_or = every == {"or"} and bool(words[-1])
        is_offer = (is_dual and (not every or (every == {"and"} and bool(words[-1])))) or (not every and _ONE_OF.search(row) is not None)
        if not (is_or or is_offer):
            return False
    return True
