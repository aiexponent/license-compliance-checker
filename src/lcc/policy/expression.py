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
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache

# Values that say "no license was identified". They are never a license.
UNRESOLVED_LICENSES = frozenset({"", "unknown", "noassertion", "none"})

# Different names for one license.
_ALIAS_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"gemma", "deepmind-gemma"}),
    frozenset({"mistral", "mistral-ai"}),
    frozenset({"odbl", "odbl-1.0"}),
    frozenset({"odc-by", "odc-by-1.0"}),
    frozenset({"pddl", "pddl-1.0"}),
)

_LLAMA = re.compile(r"^llama[- ]?(\d.*)$")
# GPL-3.0 is the deprecated SPDX name of GPL-3.0-only, and GPL-3.0+ of
# GPL-3.0-or-later. "-only" and "-or-later" are different grants and stay apart.
_GNU = re.compile(r"^((?:a|l)?gpl|gfdl)-(\d+(?:\.\d+)*)(-only|-or-later|\+)?$")
_REFERENCE_PREFIX = re.compile(r"^(?:documentref-[a-z0-9.\-]+:)?licenseref-")

_TOKEN = re.compile(r"\s*([()]|[A-Za-z0-9.\-+:_]+)")
_OPERATORS = frozenset({"and", "or", "with"})
# Signs that free text may name more than one license.
_COMPOUND_TEXT = re.compile(r"\b(?:and|or|with)\b|[(),;/&|]", re.IGNORECASE)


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


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    position = 0
    text = text.rstrip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None:
            raise ExpressionError(f"Cannot read license expression '{text}'")
        tokens.append(match.group(1))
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


def _fold(name: str) -> str:
    return _REFERENCE_PREFIX.sub("", name.strip().lower())


def _spellings(name: str) -> set[str]:
    """Every spelling of ``name`` that means exactly the same license."""
    folded = _fold(name)
    spellings = {folded}
    for group in _ALIAS_GROUPS:
        if folded in group:
            spellings |= group
    llama = _LLAMA.match(folded)
    if llama:
        spellings |= {f"llama-{llama.group(1)}", f"llama{llama.group(1)}"}
    gnu = _GNU.match(folded)
    if gnu:
        base = f"{gnu.group(1)}-{gnu.group(2)}"
        if gnu.group(3) in (None, "-only"):
            spellings |= {base, f"{base}-only"}
        else:
            spellings |= {f"{base}+", f"{base}-or-later"}
    return spellings


def matches(name: str, pattern: str, *, match_family: bool = False) -> bool:
    """Compare a license name with a policy pattern.

    ``match_family`` widens the pattern in two ways. Use it to deny or review,
    never to allow.

    * ``AGPL-*`` also matches a bare ``AGPL``, which is what a resolver reports
      when it cannot tell the version.
    * ``AGPL-3.0`` also matches ``AGPL-3.0-or-later``. Someone who denies the
      license without a suffix does not expect the other spelling to get through.
      ``AGPL-3.0-only`` stays exact.
    """
    folded_pattern = _fold(pattern)
    spellings = _spellings(name)
    if any(fnmatch.fnmatchcase(spelling, folded_pattern) for spelling in spellings):
        return True
    if not match_family:
        return False
    if folded_pattern.endswith("-*"):
        return folded_pattern[:-2] in spellings
    gnu = _GNU.match(folded_pattern)
    return gnu is not None and gnu.group(3) is None and f"{folded_pattern}-or-later" in spellings


def first_match(name: str, patterns: Iterable[str], *, match_family: bool = False) -> str | None:
    """Return the first pattern that matches ``name``."""
    return next((pattern for pattern in patterns if matches(name, pattern, match_family=match_family)), None)


def words(text: str) -> list[str]:
    """License-like words in text that is not a valid expression."""
    return [word for word in re.findall(r"[A-Za-z0-9.\-+:_]+", text) if word.lower() not in _OPERATORS]


def may_be_compound(text: str) -> bool:
    """True when free text could name more than one license."""
    return _COMPOUND_TEXT.search(text) is not None


@lru_cache(maxsize=1)
def _known_exceptions() -> frozenset[str]:
    from license_expression import get_spdx_licensing

    symbols = get_spdx_licensing().known_symbols
    return frozenset(
        key.lower()
        for key, symbol in symbols.items()
        if getattr(symbol, "is_exception", False) and not key.lower().startswith("licenseref-")
    )


def is_known_exception(exception: str) -> bool:
    """True when ``exception`` is on the SPDX exceptions list."""
    return exception.lower() in _known_exceptions()
