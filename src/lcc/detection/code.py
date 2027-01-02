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

"""
Read a manifest that is a program, such as a Gemfile or a build.gradle, without running it.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterator

_BRACKET = re.compile(r"[()\[\]{}]")
_STOP = re.compile(r"[\n;()\[\]{}]")
_COMMA = re.compile(r"[,(\[{]")
_NOT_BLANK = re.compile(r"\S")
# No person writes a build file with more brackets inside each other.
_MAX_NESTING = 200


class Code:
    """The text of a program without its comments, and where its strings and brackets are.

    ``parts`` finds the strings in a group ``string``, and the comments. Its group
    ``open`` is there for one that never ends. ``bare`` has two quotes and blanks
    in place of each string, so a word in it is a word of the program. Every position
    is the same in ``text`` and in ``bare``.
    """

    def __init__(self, source: str, parts: re.Pattern[str]) -> None:
        self.is_open = False

        def without_comment(match: re.Match[str]) -> str:
            self.is_open = self.is_open or match["open"] is not None
            return match[0] if match["string"] is not None else _blank(match[0])

        self.text = parts.sub(without_comment, source)
        self.bare = parts.sub(lambda match: '"' + _blank(match[0][1:-1]) + '"' * (len(match[0]) > 1), self.text)
        self._lines = [match.start() for match in re.finditer("\n", source)]
        # Each opening bracket and the one that closes it.
        self._closing: dict[int, int] = {}
        # The place of each bracket, and the opening bracket around the text after it.
        self._brackets: list[int] = []
        self._outer: list[int] = [-1]
        self.is_too_nested = False
        opened: list[int] = []
        for match in _BRACKET.finditer(self.bare):
            if match[0] in "([{":
                opened.append(match.start())
            elif opened:
                self._closing[opened.pop()] = match.start()
            self._brackets.append(match.start())
            self._outer.append(opened[-1] if opened else -1)
            self.is_too_nested = self.is_too_nested or len(opened) > _MAX_NESTING
        # The result of end_of_statement for each place that it went through.
        self._ends: dict[tuple[int, int], int] = {}

    def line(self, position: int) -> int:
        """The number of the line that holds ``position``."""
        return bisect_right(self._lines, position - 1) + 1

    def closing(self, position: int) -> int:
        """Where the bracket at ``position`` is closed. The end of the text when it never is."""
        return self._closing.get(position, len(self.bare))

    def calls(self, pattern: re.Pattern[str]) -> Iterator[tuple[re.Match[str], int]]:
        """Each place where ``pattern`` is a word of the program, and the end of that statement.

        The rest of a line after a call is part of it. A call on a later line is not, also
        when there is a comma before it. So no text is read again for each call.
        """
        matches = list(pattern.finditer(self.bare))
        beside: dict[int, list[int]] = defaultdict(list)
        for match in matches:
            beside[self._around(match.start())].append(match.start())
        done = 0
        for match in matches:
            if match.start() >= done:
                line = bisect_left(self._lines, match.end())
                end_of_line = self._lines[line] if line < len(self._lines) else len(self.bare)
                others = beside[self._around(match.start())]
                later = bisect_right(others, end_of_line)
                end = self.end_of_statement(match.end(), len(self.bare))
                end = min(end, others[later]) if later < len(others) else end
                yield match, end
                done = min(end, end_of_line)

    def _around(self, position: int) -> int:
        """The opening bracket around ``position``, or -1."""
        return self._outer[bisect_left(self._brackets, position)]

    def skip_blanks(self, position: int, end: int) -> int:
        match = _NOT_BLANK.search(self.bare, position, end)
        return match.start() if match else end

    def end_of_statement(self, position: int, end: int) -> int:
        """The end of the line, or a later one when a bracket, a comma or an operator goes on there."""
        places = []
        found = None
        while found is None:
            found = self._ends.get((position, end))
            if found is not None:
                break
            places.append((position, end))
            match = _STOP.search(self.bare, position, end)
            if match is None:
                found = end
            elif match[0] in "([{":
                position = min(self.closing(match.start()) + 1, end)
            elif match[0] == "\n":
                before = self.bare[max(0, match.start() - 200) : match.start()].rstrip()
                following = self.skip_blanks(match.start(), end)
                if before.endswith((",", "\\", "+", "=", "?", "&&", "||", "->")) or self.bare.startswith((".", "?.", "?:", "+ "), following):
                    position = following
                else:
                    found = match.start()
            else:
                found = match.start()
        self._ends.update(dict.fromkeys(places, found))
        return found

    def split(self, start: int, end: int) -> list[tuple[int, int]]:
        """The places between the commas, without those inside brackets."""
        places = []
        position = first = start
        while match := _COMMA.search(self.bare, position, end):
            if match[0] == ",":
                places.append((first, match.start()))
                position = first = match.end()
            else:
                position = min(self.closing(match.start()) + 1, end)
        places.append((first, end))
        return [(self.skip_blanks(first, last), last) for first, last in places if self.bare[first:last].strip()]


def _blank(text: str) -> str:
    """Spaces in place of every character. Lines stay lines."""
    return re.sub(r"[^\n]", " ", text)
