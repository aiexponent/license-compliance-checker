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
Read the arguments of ``setup()`` without running any code.
"""

from __future__ import annotations

import ast
from collections import defaultdict

_ADDS_ITEM = {"append": 0, "insert": 1}
_ADDS_ITEMS = frozenset({"extend", "update"})
# These add no package to a list or a map.
_READS = frozenset({"get", "keys", "values", "items", "copy", "index", "count", "sort", "reverse", "remove", "pop", "clear"})
_READERS = _READS | _ADDS_ITEM.keys() | _ADDS_ITEMS | {
    "print", "len", "sorted", "list", "tuple", "set", "dict", "str", "repr", "isinstance", "type", "bool", "sum", "any", "all",
    "enumerate", "zip", "map", "filter", "min", "max", "join", "format", "iter", "reversed", "deepcopy", "chain", "info", "debug",
}  # fmt: skip
_BUILD_TOOLS = frozenset({"setuptools", "distutils", "skbuild", "numpy"})


class SetupFile:
    """The values that a setup.py gives to ``setup()``, as far as they are plain text in the file.

    A list can be built in several steps. Every step counts, also one inside an
    ``if``, because LCC cannot know which of them will run. When the file changes
    a list in a way that LCC does not follow, the list is not complete.
    """

    def __init__(self, source: str) -> None:
        nodes = list(ast.walk(ast.parse(source)))
        self._values: dict[str, list[ast.expr]] = defaultdict(list)
        # What "x.append(...)" adds to x.
        self._items: dict[str, list[ast.expr]] = defaultdict(list)
        # Two names for one list, as in "x = y".
        self._same: dict[str, set[str]] = defaultdict(set)
        # Names that the code changes in a way that LCC does not follow.
        self._unclear: set[str] = set()
        # "x = y['key']": a change of x is a change of y.
        self._parts: list[tuple[str, str]] = []
        self._calls: list[ast.Call] = []
        self._setup = {"setup"}
        self.is_build_script = False
        for node in nodes:
            self._note_import(node)
        for node in nodes:
            self._note(node)
        for name, whole in self._parts:
            if name in self._items or name in self._unclear or len(self._values[name]) > 1:
                self._unclear.add(whole)

    def _note_import(self, node: ast.AST) -> None:
        modules = [node.module or ""] if isinstance(node, ast.ImportFrom) else [item.name for item in node.names] if isinstance(node, ast.Import) else []
        self.is_build_script = self.is_build_script or any(module.split(".")[0] in _BUILD_TOOLS for module in modules)
        if isinstance(node, ast.ImportFrom):
            self._setup |= {item.asname for item in node.names if item.name == "setup" and item.asname}
        elif isinstance(node, ast.Assign) and _name(node.value) == "setup":
            self._setup |= {target.id for target in node.targets if isinstance(target, ast.Name)}

    def _note(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._note_value(target, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value:
            self._note_value(node.target, node.value)
        elif isinstance(node, ast.For):
            self._note_value(node.target, None)
        elif isinstance(node, ast.Call):
            self._note_call(node)

    def _note_call(self, node: ast.Call) -> None:
        name = _name(node.func)
        if name in self._setup:
            self._calls.append(node)
            return
        if name not in _READERS:
            # A function can change the list that it gets.
            self._unclear |= {item.id for item in [*node.args, *(keyword.value for keyword in node.keywords)] if isinstance(item, ast.Name)}
        if not isinstance(node.func, ast.Attribute) or name in _READS:
            return
        owner = node.func.value
        added = [node.args[_ADDS_ITEM[name]]] if name in _ADDS_ITEM and len(node.args) > _ADDS_ITEM[name] else []
        if isinstance(owner, ast.Name) and added:
            self._items[owner.id] += added
        elif isinstance(owner, ast.Name) and name in _ADDS_ITEMS:
            self._values[owner.id] += [*node.args, _map(node.keywords)]
        elif isinstance(owner, ast.Subscript) and isinstance(owner.value, ast.Name) and (added or name == "extend"):
            # "x['key'].append(value)" is one more entry of the map x.
            self._values[owner.value.id].append(ast.Dict([owner.slice], [ast.List(added or node.args)]))
        else:
            self._unclear.add(_root(owner))

    def _note_value(self, target: ast.expr, value: ast.expr | None) -> None:
        if isinstance(target, ast.Name) and value is not None:
            self._values[target.id].append(value)
            if isinstance(value, ast.Name):
                self._same[value.id].add(target.id)
                self._same[target.id].add(value.id)
            elif isinstance(value, ast.Subscript):
                self._parts.append((target.id, _root(value)))
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and value is not None:
            # "x['key'] = value" is one more entry of the map x.
            self._values[target.value.id].append(ast.Dict(keys=[target.slice], values=[value]))
        elif isinstance(target, (ast.Tuple, ast.List)):
            self._unclear |= {_root(item) for item in target.elts}
        else:
            self._unclear.add(_root(target))

    @property
    def has_call(self) -> bool:
        return bool(self._calls)

    def argument(self, name: str) -> tuple[list[str], bool]:
        """Every text in the argument ``name``, and False when a part of it could not be read.

        Each list of the file is read once. "b = a + a" does not add the texts of a twice,
        so a file cannot make the result longer than the file itself.
        """
        keywords: list[ast.expr | None] = [_map(call.keywords) for call in self._calls]
        values, is_complete = self._entries(keywords, name)
        texts, is_whole = self._texts(values)
        return texts, is_complete and is_whole

    def _names(self, name: str) -> set[str]:
        """``name`` and every other name of the same list."""
        names = {name}
        rest = [name]
        while rest:
            new = self._same.get(rest.pop(), set()) - names
            names |= new
            rest += new
        return names

    def _entries(self, nodes: list[ast.expr | None], name: str) -> tuple[list[ast.expr | None], bool]:
        """What the maps ``nodes`` hold under ``name``, and False when something else may be there."""
        found: list[ast.expr | None] = []
        is_complete = True
        seen: set[str] = set()
        rest = nodes[::-1]
        while rest:
            node = rest.pop()
            parts: list[ast.expr | None] = []
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if key is None:
                        # {**other}
                        parts.append(value)
                    elif not isinstance(key, ast.Constant):
                        is_complete = False
                    elif key.value == name:
                        found.append(value)
            elif isinstance(node, ast.Name):
                names = self._names(node.id) if node.id not in seen else set()
                seen |= names
                parts = [value for item in sorted(names) for value in self._values.get(item, ())]
                is_complete = is_complete and not names & self._unclear and bool(parts or not names)
            elif isinstance(node, ast.Call) and _name(node.func) == "dict" and isinstance(node.func, ast.Name):
                parts = [*node.args, _map(node.keywords)]
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                parts = [node.left, node.right]
            elif isinstance(node, ast.IfExp):
                parts = [node.body, node.orelse]
            elif not isinstance(node, ast.Constant):
                is_complete = False
            rest += parts[::-1]
        return found, is_complete

    def _texts(self, nodes: list[ast.expr | None]) -> tuple[list[str], bool]:
        """Every text in some expressions, and False when a part of them could not be read."""
        texts: list[str] = []
        is_complete = True
        seen: set[str] = set()
        rest = nodes[::-1]
        while rest:
            node = rest.pop()
            parts: list[ast.expr | None] = []
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                texts.append(node.value)
            elif isinstance(node, ast.Constant):
                is_complete = is_complete and node.value is None
            elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                parts = [*node.elts]
            elif isinstance(node, ast.Dict):
                parts = [*node.values]
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                parts = [node.left, node.right]
            elif isinstance(node, ast.Starred):
                parts = [node.value]
            elif isinstance(node, ast.IfExp):
                parts = [node.body, node.orelse]
            elif isinstance(node, ast.Name) and node.id in self._values:
                names = self._names(node.id) if node.id not in seen else set()
                seen |= names
                parts = [value for name in sorted(names) for value in (*self._values.get(name, ()), *self._items.get(name, ()))]
                is_complete = is_complete and not names & self._unclear
            else:
                is_complete = False
            rest += parts[::-1]
        return texts, is_complete


def _map(keywords: list[ast.keyword]) -> ast.Dict:
    """Keywords as a map. ``**other`` has no key."""
    return ast.Dict([None if item.arg is None else ast.Constant(item.arg) for item in keywords], [item.value for item in keywords])


def _name(node: ast.expr) -> str:
    """The last name in ``a.b.name``."""
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _root(node: ast.expr) -> str:
    """The first name in ``name['key'].method(...)``."""
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call, ast.Starred)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else ""
