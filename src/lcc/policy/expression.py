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

"""License names and SPDX expressions, as the policy engine reads them.

Two jobs live here:

* ``matches`` compares a license name with a policy pattern. Resolvers and
  policy authors spell the same license differently (``LicenseRef-llama-3.1``,
  ``llama3.1``, ``llama-3.1``), and a spelling difference must not turn a denial
  into a pass.
* ``parse_expression`` turns ``(MIT OR Apache-2.0) AND SSPL-1.0`` into a tree, so
  that AND and OR can be judged by what they mean.
"""

from __future__ import annotations

import fnmatch
import re
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache

from lcc.policy.names import (
    GNU_FAMILIES,
    NOT_EXCEPTIONS,
    known_families,
    known_licenses,
    name_in_text,
    standard_name,
)

# Values that say "no license was identified". They are never a license.
UNRESOLVED_LICENSES = frozenset({"", "unknown", "noassertion", "none"})

# Different names for one license.
_ALIAS_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"gemma", "deepmind-gemma"}),
    frozenset({"mistral", "mistral-ai"}),
    frozenset({"odbl", "odbl-1.0"}),
    frozenset({"odc-by", "odc-by-1.0"}),
    frozenset({"pddl", "pddl-1.0"}),
    # The Python Software Foundation License is in both SPDX families.
    frozenset({"psf", "python"}),
)

_LLAMA = re.compile(r"^llama[- ]?(\d.*)$")
# A GNU license as people write it: "GPLv3+", "GPL 3.0", "GNU General Public
# License v3 or later". PyPI passes on all of these.
_GNU_TEXT = re.compile(
    r"""
    (?<![a-z0-9]) (?<!nethack\ )
    (?:gnu[\s_-]+)?
    (?:(?P<kind>affero|lesser|library(?:\s+or\s+lesser)?)\s+)?
    (?:(?:general|(?<=gnu\ )|(?<=affero\ )|(?<=lesser\ )|(?<=library\ ))\s*public\s+licen[cs]e|(?P<short>[al]?gpl)(?![a-uw-z])|(?P<fdl>free\s+documentation\s+licen[cs]e|g?fdl(?![a-uw-z])))
    (?:\s+licen[cs]e)?
    (?:
        [\s,(_-]* (?P<least>>=\s*)? (?:version|ver|v)?\.?\s*
        (?P<version>[1-3](?:\.\d+)*) (?![\da-z])
        (?:
            (?P<later>\s*\+|[\s,_-]+or[\s_-]+(?:\(at\s+your\s+option\)\s+)?(?:any[\s_-]+)?(?:later|newer)(?:\s+version)?)
            |[\s_-]+only
        )?
        (?![a-z0-9])
    )?
    """,
    re.VERBOSE,
)
_GNU_KINDS = {"affero": "agpl", "lesser": "lgpl", "library": "lgpl"}
# A license field can hold a full license text. Only its title says which license it is.
_TITLE_LENGTH = 200
# "GPLv3*" in a policy means "GPL-3*".
_GNU_WILDCARD = re.compile(r"^((?:a|l)?gpl|gfdl)[ -]?v?(?=\d[^ ]*\*)")
# GPL-3.0 is the deprecated SPDX name of GPL-3.0-only, and GPL-3.0+ of
# GPL-3.0-or-later. "-only" and "-or-later" are different grants and stay apart.
_GNU = re.compile(r"^((?:a|l)?gpl|gfdl)-(\d+(?:\.\d+)*)(-only|-or-later|\+)?$")
# "GPL-2.0 WITH Classpath-exception-2.0" and the older "GPL-2.0-with-classpath-exception".
_WITH = re.compile(r"^(\S.*?)\s+with\s+(\S.*)$|^((?:[al]?gpl|gfdl)\S*?)-with-(\S+)$", re.IGNORECASE)
_OLD_EXCEPTION_NAMES = {
    ("gpl-2.0", "autoconf-exception"): "Autoconf-exception-2.0",
    ("gpl-2.0", "bison-exception"): "Bison-exception-2.2",
    ("gpl-2.0", "classpath-exception"): "Classpath-exception-2.0",
    ("gpl-2.0", "font-exception"): "Font-exception-2.0",
    ("gpl-2.0", "gcc-exception"): "GCC-exception-2.0",
    ("gpl-3.0", "autoconf-exception"): "Autoconf-exception-3.0",
    ("gpl-3.0", "gcc-exception"): "GCC-exception-3.1",
}
# IDs without a version that a sentence can name.
_SHORT_IDS = frozenset({"MIT", "ISC", "SSPL", "Unlicense", "WTFPL", "Zlib", *(name.upper() for name in GNU_FAMILIES)})
_REFERENCE_PREFIX = re.compile(r"^(?:documentref-[a-z0-9.\-]+:)?licenseref-")

_TOKEN = re.compile(r"\s*([()]|[A-Za-z0-9.\-+:_]+)")
_OPERATORS = frozenset({"and", "or", "with"})
# Signs that free text may name more than one license.
_COMPOUND_TEXT = re.compile(r"\b(?:and|or|with)\b|[(),;/&|]", re.IGNORECASE)
_SEPARATOR = re.compile(r"\s*(?:[,;|&/]|\b(?:and|or)\b)\s*", re.IGNORECASE)
# "MIT (GPL compatible)" and "compatible with GPL-3.0" do not say that the license is the GPL.
# The lengths keep a long run of "-" fast.
_COMPATIBLE = re.compile(
    r"""
    (?:(?:gnu\s+)?(?:(?:affero|lesser)\s+)?general\s+public\s+licen[cs]e|(?<![\w.+-])[\w.+-]{1,200})
    (?:\s+v?\d[\d.]*\+?)? [\s-]{1,50} compatible\b (?!\s+with)
    |\bcompatible\s+with\s+(?:the\s+)?(?:gnu\s+)?(?:(?:affero|lesser)\s+)?
    (?:general\s+public\s+licen[cs]e|[\w.+-]+)(?:\s+v?\d[\d.]*\+?)?
    """,
    re.VERBOSE | re.IGNORECASE,
)
# Real expressions have a few levels. Python stops at about 1,000 nested calls.
_MAX_DEPTH = 50
_HYPHENS = dict.fromkeys(map(ord, "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"), "-") | {0x00AD: None, 0x200B: None}


class ExpressionError(ValueError):
    """Raised when text is not a valid SPDX license expression."""


@dataclass(frozen=True)
class License:
    """One license, with its exception when there is one."""

    name: str
    exception: str | None = None

    def __str__(self) -> str:
        return f"{self.name} WITH {self.exception}" if self.exception else self.name


@dataclass(frozen=True)
class Compound:
    """Two or more terms joined by ``AND`` or ``OR``."""

    operator: str
    terms: tuple[Expression, ...]

    def __str__(self) -> str:
        return f" {self.operator} ".join(f"({term})" if isinstance(term, Compound) else str(term) for term in self.terms)


Expression = License | Compound


def parse_expression(text: str) -> Expression:
    """Parse an SPDX expression. ``WITH`` binds tightest, then ``AND``, then ``OR``."""
    tokens = _tokenize(text)
    expression, position = _parse_or(tokens, 0)
    if position != len(tokens):
        raise ExpressionError(f"Unexpected '{tokens[position]}' in license expression '{text}'")
    return expression


def clean_text(text: str) -> str:
    """Use plain hyphens and single spaces. Web pages and PDFs bring in others."""
    return " ".join(unicodedata.normalize("NFKC", text).translate(_HYPHENS).split())


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    position = 0
    depth = 0
    text = text.rstrip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None:
            raise ExpressionError(f"Cannot read license expression '{text}'")
        token = match.group(1)
        depth += {"(": 1, ")": -1}.get(token, 0)
        if depth > _MAX_DEPTH:
            raise ExpressionError(f"License expression has more than {_MAX_DEPTH} nested parentheses")
        tokens.append(token)
        position = match.end()
    return tokens


def _parse_or(tokens: Sequence[str], position: int) -> tuple[Expression, int]:
    return _parse_chain(tokens, position, "OR", _parse_and)


def _parse_and(tokens: Sequence[str], position: int) -> tuple[Expression, int]:
    return _parse_chain(tokens, position, "AND", _parse_term)


def _parse_chain(tokens, position, operator, parse_operand) -> tuple[Expression, int]:  # type: ignore[no-untyped-def]
    term, position = parse_operand(tokens, position)
    terms = [term]
    while position < len(tokens) and tokens[position].upper() == operator:
        term, position = parse_operand(tokens, position + 1)
        terms.append(term)
    return (terms[0] if len(terms) == 1 else Compound(operator, tuple(terms))), position


def _parse_term(tokens: Sequence[str], position: int) -> tuple[Expression, int]:
    if position >= len(tokens):
        raise ExpressionError("License expression ends too early")
    if tokens[position] == "(":
        expression, position = _parse_or(tokens, position + 1)
        if position >= len(tokens) or tokens[position] != ")":
            raise ExpressionError("License expression has an unclosed '('")
        return expression, position + 1

    name, position = _parse_name(tokens, position)
    if position < len(tokens) and tokens[position].lower() == "with":
        exception, position = _parse_name(tokens, position + 1)
        return License(name, exception), position
    return License(name), position


def _parse_name(tokens: Sequence[str], position: int) -> tuple[str, int]:
    if position >= len(tokens) or tokens[position] in "()" or tokens[position].lower() in _OPERATORS:
        raise ExpressionError("License expression is missing a license name")
    return tokens[position], position + 1


def is_unresolved(name: str | None) -> bool:
    """True when ``name`` says that no license was identified."""
    return name is None or _fold(name) in UNRESOLVED_LICENSES


@lru_cache(maxsize=4096)
def _fold(name: str) -> str:
    return _REFERENCE_PREFIX.sub("", clean_text(name).lower().rstrip("."))


def gnu_names(text: str) -> set[str]:
    """The GNU licenses that the start of ``text`` names, for example ``gpl-3.0-or-later``."""
    names = set()
    for match in _GNU_TEXT.finditer(text[:_TITLE_LENGTH].lower()):
        kind = (match["kind"] or "").split(" ")[0]
        family = "gfdl" if match["fdl"] else _GNU_KINDS.get(kind, match["short"] or "gpl")
        version = match["version"]
        if version is None:
            names.add(family)
            continue
        version = re.sub(r"^(\d+\.\d+)(?:\.0)+$", r"\1", version if "." in version else f"{version}.0")
        suffix = "-or-later" if match["later"] or match["least"] else "-only" if match[0].endswith("only") else ""
        names.add(f"{family}-{version}{suffix}")
    # "GNU General Public License (GPLv3)" names one license.
    return {name for name in names if not any(other.startswith(f"{name}-") and name.isalpha() for other in names)}


@lru_cache(maxsize=4096)
def _gnu_name(folded: str) -> str | None:
    """The plain name of a GNU license, when ``folded`` names one and says nothing else."""
    if len(folded) > _TITLE_LENGTH or _GNU_TEXT.sub("", folded).strip(" (),"):
        return None
    names = gnu_names(folded)
    return names.pop() if len(names) == 1 else None


def split_exception(text: str) -> tuple[str, str | None]:
    """Split ``GPL-2.0 WITH Classpath-exception-2.0`` into the license and its exception."""
    match = _WITH.match(clean_text(text))
    if match is None:
        return text, None
    name, exception = match[1] or match[3], match[2] or match[4]
    version = re.sub(r"-(only|or-later)$", "", _gnu_name(_fold(name)) or "")
    return name, _OLD_EXCEPTION_NAMES.get((version, exception.lower()), exception)


def _plain_name(folded: str) -> str:
    """The SPDX ID or family for a name as people write it. Other text stays as it is."""
    return _gnu_name(folded) or (folded if folded in known_licenses() else standard_name(folded)) or folded


@lru_cache(maxsize=4096)
def _spellings(name: str) -> frozenset[str]:
    """Every spelling of ``name`` that means exactly the same license."""
    folded = _fold(name)
    plain = _plain_name(folded)
    spellings = {folded, plain}
    for group in _ALIAS_GROUPS:
        if plain in group:
            spellings |= group
    llama = _LLAMA.match(folded)
    if llama:
        spellings |= {f"llama-{llama.group(1)}", f"llama{llama.group(1)}"}
    gnu = _GNU.match(plain)
    if gnu:
        base = f"{gnu.group(1)}-{gnu.group(2)}"
        if gnu.group(3) in (None, "-only"):
            spellings |= {base, f"{base}-only"}
        else:
            spellings |= {f"{base}+", f"{base}-or-later"}
    return frozenset(spellings)


@lru_cache(maxsize=4096)
def _fold_pattern(pattern: str) -> str:
    folded = _fold(pattern)
    return _GNU_WILDCARD.sub(r"\1-", folded) if re.search(r"[*?\[]", folded) else _plain_name(folded)


def matches(name: str, pattern: str, exception: str | None = None, *, match_family: bool = False) -> bool:
    """Compare a license name with a policy pattern.

    With ``exception``, only a pattern that names an exception can match, and the
    license and the exception are compared separately. Without it, only a pattern
    without an exception can match.

    ``match_family`` widens the pattern. Use it to deny or review, never to allow.

    * ``AGPL-*`` also matches a bare ``AGPL``, which is what a resolver reports
      when it cannot tell the version.
    * ``AGPL`` also matches every version, such as ``AGPL-3.0-only``.
    * ``AGPL-3.0`` also matches ``AGPL-3.0-or-later``. Someone who denies the
      license without a suffix does not expect the other spelling to get through.
      ``AGPL-3.0-only`` stays exact.
    * In the same way, a pattern that ends with its version matches the forms of
      that version: ``GFDL-1.3-no-invariants-only``, ``CC-BY-NC-3.0-DE``.
    * ``CC-BY-NC-4.0`` also matches ``CC BY-NC 4.0``.
    """
    pattern, pattern_exception = split_exception(pattern)
    if (exception is None) != (pattern_exception is None):
        return False
    if exception and not fnmatch.fnmatchcase(_fold(exception), _fold(pattern_exception or "")):
        return False
    folded_pattern = _fold_pattern(pattern)
    spellings = _spellings(name)
    if any(fnmatch.fnmatchcase(spelling, folded_pattern) for spelling in spellings):
        return True
    if not match_family:
        return False
    if fnmatch.fnmatchcase(_fold(name).replace(" ", "-"), folded_pattern.replace(" ", "-")):
        return True
    if folded_pattern.endswith("-*"):
        return folded_pattern[:-2] in spellings
    if not re.search(r"[\d*?]", folded_pattern) and not is_known_license(folded_pattern):
        return any(re.match(re.escape(folded_pattern) + r"-\d", spelling) for spelling in spellings)
    if not re.search(r"-v?\d+(\.\d+)+$|^gfdl-[\d.]+-(no-)?invariants$", folded_pattern):
        return False
    return any(re.match(re.escape(folded_pattern) + r"(?:-(?!compatible)|[a-z]$)", spelling) for spelling in spellings)


def may_be_one_of(name: str, patterns: Iterable[str]) -> bool:
    """True when ``name`` is too short to tell, such as ``GPL`` next to the pattern ``GPL-3.0``."""
    if is_known_license(name):
        return False
    return any(_fold_pattern(pattern).startswith(f"{spelling}-") for pattern in patterns for spelling in _spellings(name))


def first_match(
    name: str, patterns: Iterable[str], exception: str | None = None, *, match_family: bool = False
) -> str | None:
    """Return the first pattern that matches ``name``."""
    return next(
        (pattern for pattern in patterns if matches(name, pattern, exception, match_family=match_family)), None
    )


def words(text: str) -> list[str]:
    """License-like words in text that is not a valid expression."""
    return [word for word in re.findall(r"[A-Za-z0-9.\-+:_]+", text) if word.lower() not in _OPERATORS]


def may_be_compound(text: str) -> bool:
    """True when free text could name more than one license."""
    if _names_one(text):
        return False
    return _COMPOUND_TEXT.search(text) is not None or sum(map(_looks_like_a_license, _parts(text))) > 1


def names_several(text: str) -> bool:
    """True when ``text`` clearly holds more than one license, such as ``GPL-3.0, AGPL-3.0``."""
    if _names_one(text):
        return False
    try:
        # A wildcard is valid in a policy, but not in an expression.
        return isinstance(parse_expression(re.sub(r"[*?]", "x", text)), Compound)
    except ExpressionError:
        parts = _parts(text)
        if len(parts) > 1 and all(map(_looks_like_a_license, parts)):
            return True
        return sum(_looks_like_a_license(part) or is_known_name(part) for part in _SEPARATOR.split(text) if part) > 1


def license_inside(text: str) -> str | None:
    """A license that ``text`` names next to other words, as in ``GPL-3.0 - strong copyleft``."""
    if _names_one(text):
        return None
    try:
        parse_expression(re.sub(r"[*?]", "x", text))
    except ExpressionError:
        versioned = (word for word in words(text) if re.search(r"\d", word) and is_known_license(word))
        return next(versioned, None) or next((name.upper() for name in sorted(gnu_names(text))), None)
    return None


def without_compatible(text: str) -> str:
    """Leave out a license that ``text`` only says it is compatible with."""
    return _COMPATIBLE.sub(" ", text)


def licenses_in(text: str) -> list[tuple[int, int, str]]:
    """Every license that a sentence names: where it starts, where it ends, and its SPDX ID or family.

    Short IDs that are also normal words, such as ``curl``, do not count.
    """
    found = []
    for match in _GNU_TEXT.finditer(text.lower()):
        names = gnu_names(match[0])
        found += [(match.start(), match.end(), name) for name in names]
    for match in name_in_text().finditer(text):
        # The match can start with other words, as in "the MIT License".
        name = standard_name(match[0]) or standard_name(match[0].split(maxsplit=1)[-1])
        found += [(match.start(), match.end(), name)] if name else []
    for match in re.finditer(r"[A-Za-z0-9.\-+:_]+", text):
        word = match[0].rstrip(".:")
        if word in _SHORT_IDS or (re.match(r"[^A-Za-z]*[A-Za-z].*\d", word) and is_known_license(word)):
            found.append((match.start(), match.end(), _plain_name(_fold(word))))
    # The longest find wins where two of them overlap.
    kept: list[tuple[int, int, str]] = []
    for item in sorted(found, key=lambda item: (item[0], -item[1], "-" not in item[2])):
        if not kept or item[0] >= kept[-1][1]:
            kept.append(item)
        elif item[1] - item[0] > kept[-1][1] - kept[-1][0]:
            kept[-1] = item
    return [(start, end, known_licenses().get(name, name)) for start, end, name in kept]


def _names_one(text: str) -> bool:
    """True when the whole ``text`` is the name of one license."""
    folded = _fold(text)
    return folded in known_licenses() or _gnu_name(folded) is not None or standard_name(folded) is not None


def _parts(text: str) -> list[str]:
    return [part for part in re.split(r"[\s/|&]+", text) if part]


def _looks_like_a_license(word: str) -> bool:
    return is_known_license(word) or re.fullmatch(r"[\w.-]+\*", word) is not None


def is_known_name(name: str) -> bool:
    """True for a known license, and for a name without a version, such as ``GPL`` or ``BSD License``."""
    return is_known_license(name) or not known_families().isdisjoint(_spellings(name))


def is_known_license(name: str) -> bool:
    """True when ``name`` is on the SPDX list or is a name that LCC gives to an AI license."""
    return not known_licenses().keys().isdisjoint(_spellings(name))


@lru_cache(maxsize=1)
def _known_exceptions() -> frozenset[str]:
    from license_expression import get_spdx_licensing

    symbols = get_spdx_licensing().known_symbols
    return frozenset(
        key.lower()
        for key, symbol in symbols.items()
        if getattr(symbol, "is_exception", False)
        and not key.lower().startswith("licenseref-")
        and key.lower() not in NOT_EXCEPTIONS
    )


def is_known_exception(exception: str) -> bool:
    """True when ``exception`` is on the SPDX exceptions list."""
    return exception.lower() in _known_exceptions()
