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

"""Policy management helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import reprlib
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover
    yaml = None  # type: ignore

from lcc.config import LCCConfig
from lcc.policy.expression import (
    Compound,
    Expression,
    ExpressionError,
    License,
    clean_text,
    first_match,
    gnu_names,
    is_known_exception,
    is_known_name,
    is_unresolved,
    license_inside,
    licenses_in,
    matches,
    may_be_compound,
    may_be_one_of,
    names_several,
    parse_expression,
    split_exception,
    without_compatible,
    words,
)

# Older policies, and our own guide, spell the list names this way.
_LIST_KEY_ALIASES = {"allowed": "allow", "denied": "deny"}
_LIST_KEYS = ("allow", "deny", "review")
_CONTEXT_KEYS = frozenset(
    {
        *_LIST_KEYS,
        *_LIST_KEY_ALIASES,
        "deny_reasons",
        "description",
        "dual_license_mode",
        "dual_license_preference",
        "explanation",
        "overrides",
        "preferred_order",
        "review_reasons",
    }
)
# The engine reads the first group. The second group is information for people.
_TOP_LEVEL_KEYS = frozenset({"name", "disclaimer", "default_context", "contexts", "compatibility"})
_METADATA_KEYS = frozenset(
    {
        "$schema",
        "approved_by",
        "approved_date",
        "author",
        "authors",
        "changelog",
        "comment",
        "comments",
        "contact",
        "created",
        "created_at",
        "created_by",
        "date",
        "description",
        "effective_date",
        "homepage",
        "id",
        "last_updated",
        "license",
        "maintainer",
        "maintainers",
        "metadata",
        "notes",
        "organization",
        "owner",
        "owners",
        "references",
        "review_date",
        "reviewed_by",
        "schema_version",
        "status",
        "tags",
        "team",
        "ticket",
        "title",
        "type",
        "updated",
        "updated_at",
        "updated_by",
        "url",
        "version",
    }
)
_OVERRIDE_KEYS = frozenset({"decision", "explanation", "license", "reason"})
# In an override, "status" looks like the decision, and a date looks like a limit that LCC would apply.
_OVERRIDE_METADATA_KEYS = _METADATA_KEYS - {"status", "effective_date"}
_DATE_LIMIT = re.compile(r"expir|^valid(?:_|ity|$)|until|effective|(?:start|end|from|to)_?(?:date|on|at)$|^(?:start|end|ends|starts)$")
# What an override may decide, with the list names as other words for it.
_DECISIONS = {
    "pass": "pass",
    "warning": "warning",
    "violation": "violation",
    "allow": "pass",
    "review": "warning",
    "deny": "violation",
}
_POLICY_SUFFIXES = (".yml", ".yaml", ".json")

# SHA-256 of bundled policies that a newer release replaced. Policies are copied
# to the user's folder once, so a corrected policy would never reach people who
# already have a copy. A copy that still matches one of these was not edited by
# the user and is safe to replace. When you change a bundled policy, add the hash
# of the version you are replacing.
_SUPERSEDED_TEMPLATES = frozenset(
    {
        "7d5ac2faccb05c357b3baad9478268c6f33b37f7562f3efd7198d2cc5d75df11",  # ai-ml-permissive, 1.0.0 to 2.0.3
        "d31f1d5d1befb408a6211a8901f0de244abe293dfaa51fb328314c17105ced13",  # ai-ml-research, 1.0.0 to 2.0.3
        "a0b61efaa7a2d27284e92c79993c67ebd8392f6180f50ff3bafddb790ff7bbbf",  # ai-ml-strict, 1.0.0 to 2.0.3
        "b57183eccf27f18817c3bb93588b55c8525f93ee529bb7420001a3eb70b4e20b",  # copyleft-friendly
        "54aa8626efa8c2032e4a622e1cc194ef32b900c10d88e05078e7ad9411f23d08",  # eu-ai-act-compliance
        "61c9941b93e662943078a92455167a76f5d814702247312dec9f5c3e62c0283a",  # permissive
        "85478ec399a44851375b21c22212bb34569fa9086b5e55a8afdaa1cd72fa3828",  # permissive
    }
)


_MERGE_TAG = "tag:yaml.org,2002:merge"


class PolicyError(RuntimeError):
    """Raised for invalid policy operations."""


# Anchors can make a small policy very large when it is written out, so a message never holds a whole value.
_MAX_TEXT = 200
_MAX_ERRORS = 50
_SHORT = reprlib.Repr()
_SHORT.maxlevel, _SHORT.maxlist, _SHORT.maxdict, _SHORT.maxstring, _SHORT.maxother = 2, 4, 4, _MAX_TEXT, _MAX_TEXT


def as_text(value: object) -> str:
    """Turn a policy value into text. A list or a mapping is shortened."""
    return _SHORT.repr(value) if isinstance(value, (list, dict, tuple, set)) else str(value)


def _short(value: object) -> str:
    text = as_text(value)
    return text if len(text) <= _MAX_TEXT else f"{text[:_MAX_TEXT]}..."


def _check_yaml_nodes(root: Any) -> None:
    """Reject repeated keys and anchors that contain themselves.

    YAML keeps only the last of two equal keys, so a second ``deny`` would drop
    the first. This walks the nodes without recursion and visits each one once,
    also when many aliases point to it.
    """
    seen: set[int] = set()
    parents: set[int] = set()
    stack = [(root, False)] if root is not None else []
    while stack:
        node, is_finished = stack.pop()
        if is_finished:
            parents.discard(id(node))
            continue
        if id(node) in parents:
            raise PolicyError(f"The anchor on line {node.start_mark.line + 1} contains itself.")
        if id(node) in seen or isinstance(node, yaml.ScalarNode):
            continue
        seen.add(id(node))
        parents.add(id(node))
        stack.append((node, True))
        if isinstance(node, yaml.MappingNode):
            keys: set[object] = set()
            for key, value in node.value:
                if key.tag == _MERGE_TAG:
                    _check_merge(key, value, is_repeated=_MERGE_TAG in keys)
                    keys.add(_MERGE_TAG)
                elif isinstance(key, yaml.ScalarNode):
                    if (key.tag, key.value) in keys:
                        raise PolicyError(f"Key '{_short(key.value)}' is repeated on line {key.start_mark.line + 1}.")
                    keys.add((key.tag, key.value))
                stack += [(key, False), (value, False)]
        else:
            stack += [(item, False) for item in node.value]


def _check_merge(key: Any, value: Any, *, is_repeated: bool) -> None:
    """YAML keeps only the last of two ``<<`` lines, and only one of two ``deny`` lists that ``<<`` brings in."""
    line = key.start_mark.line + 1
    if is_repeated:
        raise PolicyError(f"Key '<<' is repeated on line {line}. Only the last one would count. Write '<<: [*a, *b]'.")
    seen: set[str] = set()
    for source in value.value if isinstance(value, yaml.SequenceNode) else []:
        names = {name.value for name, _ in _entries(source) if isinstance(name, yaml.ScalarNode)}
        twice = sorted(names & seen & {*_LIST_KEYS, *_LIST_KEY_ALIASES, "overrides"})
        if twice:
            raise PolicyError(f"Line {line} merges two '{twice[0]}' entries. Only one would count. Write them out as one.")
        seen |= names


def _entries(node: Any) -> list[tuple[Any, Any]]:
    """The keys and values of a mapping node, with those that ``<<`` brings in."""
    entries = []
    stack, seen = [node], set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            stack += node.value
        elif isinstance(node, yaml.MappingNode):
            stack += [value for key, value in node.value if key.tag == _MERGE_TAG]
            entries += [(key, value) for key, value in node.value if key.tag != _MERGE_TAG]
    return entries


def _with_text_names(content: str, root: Any) -> str:
    """Put quotes around context names such as 2024, 1.0 and on, which YAML reads as a number or as true."""
    names = {}
    for key, value in _entries(root):
        if key.value == "default_context" and value.tag != "tag:yaml.org,2002:null":
            names[value.start_mark.index] = value
        elif key.value == "contexts":
            names.update({name.start_mark.index: name for name, _ in _entries(value)})
    for start, node in sorted(names.items(), reverse=True):
        if isinstance(node, yaml.ScalarNode) and node.style is None and node.tag != "tag:yaml.org,2002:str":
            content = f"{content[:start]}{json.dumps(node.value)}{content[node.end_mark.index:]}"
    return content


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """The same check for JSON."""
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:
            raise PolicyError(f"Key '{_short(key)}' is repeated.")
        data[key] = value
    return data


def reject_empty(value: object, source: str) -> None:
    """Stop on a value that was given but is empty, such as ``--policy "$POLICY"`` with POLICY not set."""
    if isinstance(value, str) and not value.strip():
        raise PolicyError(f"{source} is empty. Give it a value, or leave it out.")


def is_policy_path(supplied: str) -> bool:
    """True when ``supplied`` is written as a file path, and False when it is a policy name.

    A plain word is always a name. Otherwise a file called ``permissive`` in the
    scanned project could replace the policy of that name.
    """
    separators = [separator for separator in (os.sep, os.altsep) if separator]
    return supplied.lower().endswith(_POLICY_SUFFIXES) or any(separator in supplied for separator in separators)


@dataclass
class Policy:
    name: str
    data: dict[str, object]
    path: Path


@dataclass
class PolicyAlternative:
    license: str
    disposition: str  # allow | deny | review | unknown
    reason: str | None = None


@dataclass
class PolicyDecision:
    status: str  # pass | warning | violation
    context: str
    chosen_license: str | None
    reasons: list[str] = field(default_factory=list)
    alternatives: list[PolicyAlternative] = field(default_factory=list)
    disclaimer: str | None = None
    explanation: str | None = None
    override: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "context": self.context,
            "chosen_license": self.chosen_license,
            "reasons": list(self.reasons),
            "alternatives": [asdict(item) for item in self.alternatives],
            "disclaimer": self.disclaimer,
            "explanation": self.explanation,
            "override": self.override,
        }


class PolicyManager:
    """Loads, validates, and stores policy documents."""

    def __init__(self, config: LCCConfig) -> None:
        self.config = config
        # An empty path is the current folder, so its files would become the policies.
        reject_empty(os.getenv("LCC_POLICY_DIR"), "The environment variable LCC_POLICY_DIR")
        base_dir = Path(os.path.abspath(os.getenv("LCC_POLICY_DIR", Path.home() / ".lcc" / "policies")))
        base_dir.mkdir(parents=True, exist_ok=True)
        self.policy_dir = base_dir
        # Bundled policies that could not be written to the folder, for example because it is read-only.
        self._unwritten: dict[Path, str] = {}
        self._bundled_texts: set[str] = set()
        self._seed_templates()
        template_output = getattr(config, "template_dir", None)
        if template_output:
            template_output.mkdir(parents=True, exist_ok=True)

    def _seed_templates(self) -> None:
        """Populate the policy directory with bundled templates."""

        # Bundled resources inside the package
        try:
            package_root = importlib_resources.files("lcc.data.policies")
            for resource in package_root.iterdir():
                if resource.is_file() and resource.name.endswith((".yml", ".yaml")):
                    destination = self.policy_dir / resource.name
                    content = resource.read_text(encoding="utf-8")
                    self._bundled_texts.add(content)
                    if not self._files_named(destination.stem) or _is_superseded_template(destination):
                        self._seed(destination, content)
        except (ModuleNotFoundError, FileNotFoundError):  # pragma: no cover - defensive
            pass

        # Repository-mounted fallbacks to support editable installs
        fallback_dirs = [
            Path(__file__).resolve().parent.parent.parent / "policies",
            Path(__file__).resolve().parent.parent.parent.parent / "policies",
            Path(__file__).resolve().parent.parent.parent.parent / "policy" / "templates",
        ]
        for directory in fallback_dirs:
            if not directory.exists():
                continue
            for pattern in ("*.yml", "*.yaml"):
                for template in directory.glob(pattern):
                    content = template.read_text(encoding="utf-8")
                    self._bundled_texts.add(content)
                    if not self._files_named(template.stem):
                        self._seed(self.policy_dir / template.name, content)

    def _seed(self, destination: Path, content: str) -> None:
        try:
            destination.write_text(content, encoding="utf-8")
        except OSError:
            self._unwritten[destination] = content

    def list_policies(self) -> list[str]:
        return sorted({policy_path.stem for policy_path in self._iter_policy_files()})

    def load_policy(self, name: str) -> Policy:
        path = self.find_policy(name)
        data = self._read_policy(path)
        errors = self.validate_policy(data)
        if errors:
            joined = "\n".join(errors)
            raise PolicyError(f"Policy '{name}' is invalid:\n{joined}")
        return Policy(name=name, data=_with_canonical_keys(data), path=path)

    def find_policy(self, name: str) -> Path:
        """Return the file that holds the named policy."""
        if not self._files_named(name):
            raise PolicyError(
                f"Policy '{name}' not found. 'lcc policy list' shows the names. To use a file, "
                "run 'lcc policy import FILE', or give 'lcc scan' its path, for example './my-policy.yml'."
            )
        return self._policy_path(name)

    def load_policy_file(self, path: Path) -> dict[str, object]:
        """Read a policy that is not in the policy folder, with the same checks as ``load_policy``."""
        data = self.read_policy_file(path)
        errors = self.validate_policy(data)
        if errors:
            joined = "\n".join(errors)
            raise PolicyError(f"Policy file '{path}' is invalid:\n{joined}")
        return _with_canonical_keys(data)

    def save_policy(self, name: str, data: dict[str, object]) -> Path:
        errors = self.validate_policy(data)
        if errors:
            raise PolicyError(f"Policy is invalid: {', '.join(errors)}")
        path = self._policy_path(name)
        self._write_policy(path, data)
        return path

    def delete_policy(self, name: str) -> None:
        if name == self.active_policy():
            raise PolicyError(
                f"Policy '{name}' is the active policy. Scans would run without a policy if it were deleted. "
                "Apply another policy first with 'lcc policy apply NAME'."
            )
        path = self._policy_path(name)
        if path.exists():
            with _clear_file_errors(path):
                path.unlink()

    def import_policy(self, source: Path) -> Path:
        if not source.exists():
            raise PolicyError("Source policy not found")
        data = self._read_policy(source)
        errors = self.validate_policy(data)
        if errors:
            raise PolicyError(f"Imported policy invalid: {', '.join(errors)}")
        name = data.get("name") or source.stem
        dest = self._policy_path(as_text(name))
        with _clear_file_errors(dest):
            dest.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        self._unwritten.pop(dest, None)
        return dest

    def read_policy_file(self, path: Path) -> dict[str, object]:
        if not path.exists():
            raise PolicyError(f"Policy file not found: {path}")
        return self._read_policy(path)

    def export_policy(self, name: str, destination: Path) -> Path:
        policy = self.load_policy(name)
        if destination.is_dir():
            destination = destination / policy.path.name
        with _clear_file_errors(destination):
            destination.write_text(self._read_text(policy.path), encoding="utf-8")
        return destination

    def validate_policy(self, data: dict[str, object]) -> list[str]:
        errors: list[str] = []
        if not isinstance(data, dict):
            return ["Policy must be a mapping."]
        name = data.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append("Policy must define a non-empty 'name'.")
        if not isinstance(data.get("disclaimer"), str):
            errors.append("Policy must include a 'disclaimer' string.")
        contexts = data.get("contexts")
        if not isinstance(contexts, dict) or not contexts:
            errors.append("Policy must define at least one context under 'contexts'.")
        else:
            for name_in_file, context_data in contexts.items():
                context_name = _short(name_in_file)
                if len(errors) >= _MAX_ERRORS:
                    errors.append("There can be more problems in the other contexts.")
                    break
                if not isinstance(context_data, dict):
                    errors.append(f"Context '{context_name}' must be a mapping.")
                    continue
                for key in context_data:
                    if key not in _CONTEXT_KEYS | _METADATA_KEYS and not str(key).startswith("x-"):
                        errors.append(
                            f"Context '{context_name}' has an unknown key '{_short(key)}', which would be ignored. "
                            f"Known keys: {', '.join(sorted(_CONTEXT_KEYS))}. For a key of your own, write 'x-{_short(key)}'."
                        )
                for key in (*_LIST_KEYS, *_LIST_KEY_ALIASES):
                    value = context_data.get(key)
                    if value is not None and not isinstance(value, list):
                        errors.append(f"Context '{context_name}' key '{key}' must be a list when present.")
                        continue
                    for item in value or []:
                        problem = _list_item_problem(item, _LIST_KEY_ALIASES.get(key, key))
                        if problem:
                            errors.append(f"Context '{context_name}' key '{key}' has the item {_SHORT.repr(item)}. {problem}")
                for reason_key in ("deny_reasons", "review_reasons"):
                    reasons = context_data.get(reason_key, {})
                    if reasons and not isinstance(reasons, dict):
                        errors.append(f"Context '{context_name}' key '{reason_key}' must be a mapping.")
                errors.extend(f"Context '{context_name}' {problem}" for problem in _unused_reasons(context_data))
                overrides = context_data.get("overrides", {})
                if overrides and not isinstance(overrides, dict):
                    errors.append(f"Context '{context_name}' overrides must be a mapping.")
                elif overrides:
                    for component, entry in overrides.items():
                        problem = _override_problem(entry)
                        if problem:
                            errors.append(f"Context '{context_name}' override for '{_short(component)}' {problem}")
                preference = context_data.get("dual_license_preference", "most_permissive")
                if preference not in {"most_permissive", "avoid_copyleft", "prefer_order"}:
                    errors.append(
                        f"Context '{context_name}' dual_license_preference must be one of "
                        "'most_permissive', 'avoid_copyleft', 'prefer_order'."
                    )
                if context_data.get("dual_license_mode", "choose") not in {"choose", "all"}:
                    errors.append(f"Context '{context_name}' dual_license_mode must be 'choose' or 'all'.")
                if preference == "prefer_order":
                    order = context_data.get("preferred_order")
                    if not isinstance(order, list) or not order:
                        errors.append(
                            f"Context '{context_name}' must define non-empty 'preferred_order' when using "
                            "'prefer_order' preference."
                        )
            if len(set(map(str, contexts))) < len(contexts):
                errors.append("Two contexts have the same name.")
            default_context = data.get("default_context")
            if default_context is not None and as_text(default_context) not in map(str, contexts):
                errors.append(f"default_context '{_short(default_context)}' is not defined under 'contexts'.")
        for key in data:
            if key in _CONTEXT_KEYS - _METADATA_KEYS:
                errors.append(f"'{key}' must be inside a context under 'contexts'. At the top level it has no effect.")
            elif key not in _TOP_LEVEL_KEYS | _METADATA_KEYS and not str(key).startswith("x-"):
                errors.append(
                    f"Unknown key '{_short(key)}' at the top level, which would be ignored. "
                    f"LCC reads: {', '.join(sorted(_TOP_LEVEL_KEYS))}. For a key of your own, write 'x-{_short(key)}'."
                )
        return errors

    def active_policy(self) -> str | None:
        return getattr(self.config, "active_policy", None)

    def set_active_policy(self, name: str) -> None:
        policy = self.load_policy(name)  # ensure exists
        config_path = Path.home() / ".lcc" / "config.yml"
        fallback_path = self.policy_dir / "config.yml"
        target_path = config_path
        try:
            config_path.parent.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            fallback_path.parent.mkdir(parents=True, exist_ok=True)
            target_path = fallback_path
        config: dict[str, Any] = {}
        if target_path.exists() and yaml:
            config = yaml.safe_load(target_path.read_text(encoding="utf-8")) or {}
        elif target_path.exists():
            config = json.loads(target_path.read_text(encoding="utf-8"))
        config["active_policy"] = policy.name
        if yaml:
            target_path.write_text(yaml.safe_dump(config), encoding="utf-8")
        else:  # pragma: no cover - rare branch
            target_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        self.config.active_policy = policy.name

    # ----------------------------
    # Internal helpers
    # ----------------------------

    def _path_in_folder(self, name: str, suffix: str) -> Path:
        """Return the path of a policy file. A name that leads out of the policy folder is an error."""
        if name.strip() in {"", ".", ".."} or any(sign in name for sign in "/\\\0"):
            raise PolicyError(f"{_SHORT.repr(name)} is not a policy name. A name cannot be empty, '.' or '..', or contain / or \\.")
        # The file itself can be a link to a shared policy, so the path is normalized but links are not followed.
        folder = os.path.join(os.path.abspath(self.policy_dir), "")
        path = os.path.normpath(os.path.join(folder, f"{name}{suffix}"))
        if not path.startswith(folder):
            raise PolicyError(f"{_SHORT.repr(name)} is not a policy name. It leads out of the policy folder.")
        return Path(path)

    def _files_named(self, name: str) -> list[Path]:
        candidates = [self._path_in_folder(name, suffix) for suffix in _POLICY_SUFFIXES]
        return [path for path in candidates if path.exists() or path in self._unwritten]

    def _policy_path(self, name: str) -> Path:
        files = self._files_named(name)
        if len(files) > 1:
            # LCC put a bundled policy next to the user's own file with that name. The user's file counts.
            files = [path for path in files if not self._is_bundled_copy(path)] or files[:1]
        if len(files) > 1:
            raise PolicyError(
                f"Policy '{name}' exists more than once: {', '.join(map(str, files))}. Keep one and delete the others."
            )
        return files[0] if files else self._path_in_folder(name, ".yaml")

    def _is_bundled_copy(self, path: Path) -> bool:
        """True for a bundled policy that the user did not edit."""
        try:
            return self._read_text(path) in self._bundled_texts or _is_superseded_template(path)
        except (OSError, UnicodeDecodeError):
            return False

    def _iter_policy_files(self) -> Iterable[Path]:
        for suffix in _POLICY_SUFFIXES:
            yield from self.policy_dir.glob(f"*{suffix}")
        yield from self._unwritten

    def _read_text(self, path: Path) -> str:
        return self._unwritten[path] if path in self._unwritten else path.read_text(encoding="utf-8")

    def _read_policy(self, path: Path) -> dict[str, object]:
        try:
            return self.parse_policy(self._read_text(path), as_json=path.suffix.lower() not in {".yml", ".yaml"})
        except (OSError, UnicodeDecodeError, PolicyError) as exc:
            raise PolicyError(f"Policy file '{path}' could not be read: {exc}") from exc

    def parse_policy(self, content: str, *, as_json: bool = False) -> dict[str, object]:
        """Parse policy text. It is not validated yet."""
        try:
            if yaml and not as_json:
                root = yaml.compose(content, Loader=yaml.SafeLoader)
                _check_yaml_nodes(root)
                text = _with_text_names(content, root)
                if text != content:
                    # 2024 and "2024" are the same name now.
                    _check_yaml_nodes(yaml.compose(text, Loader=yaml.SafeLoader))
                return yaml.safe_load(text) or {}
            return json.loads(content, object_pairs_hook=_unique_keys)
        except PolicyError:
            raise
        except Exception as exc:  # yaml.YAMLError or ValueError; yaml is an optional import
            raise PolicyError(str(exc)) from exc

    def _write_policy(self, path: Path, data: dict[str, object]) -> None:
        is_yaml = path.suffix in {".yml", ".yaml"} and yaml
        with _clear_file_errors(path):
            path.write_text(
                yaml.safe_dump(data, sort_keys=False) if is_yaml else json.dumps(data, indent=2), encoding="utf-8"
            )
        self._unwritten.pop(path, None)


def resolve_context(policy: dict[str, Any], context: str | None) -> str:
    """Return the context to evaluate. An unknown name is an error, never a fallback."""
    contexts = _contexts_by_name(policy)
    reject_empty(context, "The policy context")
    default_context = policy.get("default_context")
    if context is not None:
        name = as_text(context)
        if name not in contexts:
            raise PolicyError(f"Unknown policy context '{_short(name)}'. Available contexts: {', '.join(map(_short, contexts))}.")
    elif default_context is not None:
        name = as_text(default_context)
        if name not in contexts:
            raise PolicyError(f"default_context '{_short(name)}' is not defined in the policy.")
    elif contexts:
        name = next(iter(contexts))
    else:
        raise PolicyError("The policy has no contexts.")
    if not _has_rules(contexts[name]):
        raise PolicyError(
            f"Context '{_short(name)}' has no rules, so it would deny nothing. Add a 'deny' or 'allow' list. "
            "To accept every license on purpose, write allow: ['*']."
        )
    return name


def contexts_without_rules(policy: dict[str, Any]) -> list[str]:
    """The contexts that a scan cannot use."""
    return [name for name, context_data in _contexts_by_name(policy).items() if not _has_rules(context_data)]


def _contexts_by_name(policy: dict[str, Any]) -> dict[str, Any]:
    """The contexts with their names as text. A policy that did not come from a file can have a number as a name."""
    contexts = policy.get("contexts") or {}
    if not isinstance(contexts, dict):
        raise PolicyError("'contexts' must be a mapping.")
    named = {str(name): context_data for name, context_data in contexts.items()}
    if len(named) < len(contexts):
        raise PolicyError("Two contexts have the same name.")
    return named


def _has_rules(context_data: object) -> bool:
    keys = (*_LIST_KEYS, *_LIST_KEY_ALIASES, "overrides")
    return isinstance(context_data, dict) and any(context_data.get(key) for key in keys)


def evaluate_policy(
    policy: dict[str, Any],
    licenses: Iterable[str],
    *,
    context: str | None = None,
    component_name: str | None = None,
) -> PolicyDecision:
    """
    Evaluate resolved licenses against a policy definition.

    Parameters
    ----------
    policy:
        Loaded policy document.
    licenses:
        SPDX expressions or license identifiers discovered for a component. Each item
        is separate evidence, so every one of them has to be acceptable. Only an ``OR``
        inside one expression offers a choice.
    context:
        Usage context (e.g. "internal", "saas", "distribution"). When omitted the first
        context defined by the policy is used. An unknown context raises ``PolicyError``.
    component_name:
        Optional component identifier used when checking overrides.
    """

    context_name = resolve_context(policy, context)
    context_data: dict[str, Any] = _contexts_by_name(policy)[context_name]

    overrides = context_data.get("overrides", {})
    if isinstance(overrides, dict) and component_name and component_name in overrides:
        override_entry = overrides[component_name]
        problem = _override_problem(override_entry)
        if not isinstance(override_entry, dict):
            override_entry = {}
        reasons = [as_text(override_entry.get("reason") or "Component-level override applied.")]
        if problem:
            reasons.append(f"The override {problem}")
        return PolicyDecision(
            # An override that LCC cannot read must not let a license through.
            status="violation" if problem else _DECISIONS[override_entry.get("decision", "warning")],
            context=context_name,
            chosen_license=as_text(override_entry["license"]) if override_entry.get("license") else None,
            reasons=reasons,
            disclaimer=str(policy.get("disclaimer")) if policy.get("disclaimer") is not None else None,
            explanation=as_text(override_entry["explanation"]) if override_entry.get("explanation") else None,
            override="component",
        )

    rules = _Rules.from_context(context_data)
    expressions = list(dict.fromkeys(clean_text(item) for item in licenses if item and item.strip())) or ["UNKNOWN"]
    verdicts = [_judge(expression, rules) for expression in expressions]

    severity = max(verdict.severity for verdict in verdicts)
    status = {"deny": "violation", "review": "warning"}.get(severity.disposition, "pass")
    alternatives = list(
        {
            (item.license, item.disposition, item.reason): item for verdict in verdicts for item in verdict.alternatives
        }.values()
    )
    reasons = list(dict.fromkeys(reason for verdict in verdicts for reason in verdict.reasons))
    if status == "pass":
        reasons.append("All discovered licenses are permitted.")

    usable = list(dict.fromkeys(verdict.chosen for verdict in verdicts if verdict.severity.disposition != "deny"))
    chosen_license, selection_reason = _choose_license(usable, rules.preference, rules.preferred_order)
    if selection_reason:
        reasons.append(selection_reason)

    return PolicyDecision(
        status=status,
        context=context_name,
        chosen_license=chosen_license or verdicts[0].chosen,
        reasons=reasons,
        alternatives=alternatives,
        disclaimer=str(policy.get("disclaimer")) if policy.get("disclaimer") is not None else None,
        explanation=_resolve_context_explanation(context_data),
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

@contextmanager
def _clear_file_errors(path: Path) -> Iterator[None]:
    try:
        yield
    except (OSError, UnicodeDecodeError) as exc:
        reason = getattr(exc, "strerror", None) or exc
        raise PolicyError(f"Could not write '{path}': {reason}. Check the rights of the file and its folder.") from exc


def _ensure_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [as_text(item) for item in value]
    return []


def _ensure_mapping(value: object) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(key): as_text(val) for key, val in value.items()}
    return {}


def _list_item_problem(item: object, key: str) -> str | None:
    """Say what is wrong with an entry of ``allow``, ``deny`` or ``review``.

    An entry of ``deny`` or ``review`` that matches nothing lets a license through.
    In ``allow`` it is harmless, so any text is accepted there.
    """
    if key == "allow" and isinstance(item, str):
        return None
    if not isinstance(item, str) or not item.strip():
        return (
            "Each item must be the name of one license as text, for example '- GPL-3.0'. "
            "Write a reason under 'deny_reasons' or 'review_reasons'."
        )
    text = clean_text(item)
    if names_several(text):
        return "It holds more than one license. Write each license as its own item."
    license_, exception = split_exception(text)
    if exception and (" " in exception or names_several(license_)):
        return "It must name one license and one exception, for example 'GPL-2.0-only WITH Classpath-exception-2.0'."
    if is_known_exception(text) and not exception:
        return f"It is an exception, not a license. Name the license too, for example 'GPL-2.0-only WITH {text}'."
    named = license_inside(text)
    if named:
        return (
            f"It would not match '{named}', because of the other words. Write only '{named}', "
            "and put the reason under 'deny_reasons' or 'review_reasons'."
        )
    return None


def _unused_reasons(context_data: dict[str, Any]) -> list[str]:
    """Find a reason for a license that no list names. LCC would never act on it."""
    allow, deny, review = (_context_list(context_data, key) for key in _LIST_KEYS)
    problems = []
    for key, target in (("deny_reasons", "deny"), ("review_reasons", "review")):
        for name in _ensure_mapping(context_data.get(key)):
            if _covers([*deny, *review], name):
                continue
            # With an allow list, a license that no list names needs review, and then LCC shows this reason.
            if key == "review_reasons" and allow and not _covers(allow, name):
                continue
            problems.append(f"key '{key}' has a reason for '{_short(name)}', but '{target}' does not list it. Add it to '{target}'.")
    return problems


def _covers(patterns: list[str], name: str) -> bool:
    """True when a pattern and ``name``, which can have a wildcard too, have a license in common."""
    license_, exception = split_exception(name)
    return any(
        matches(license_, pattern, match_family=True)
        or matches(license_, pattern, exception, match_family=True)
        or matches(pattern, name, match_family=True)
        for pattern in patterns
    )


def _override_problem(entry: object) -> str | None:
    """Say what is wrong with an entry of ``overrides``."""
    if not isinstance(entry, dict):
        return "must be a mapping, for example {decision: violation, reason: ...}."
    unknown = [
        str(key) for key in entry if key not in _OVERRIDE_KEYS | _OVERRIDE_METADATA_KEYS and not str(key).startswith("x-")
    ]
    if unknown and _DATE_LIMIT.search(unknown[0].lower().replace("-", "_")):
        return (
            f"has the key '{_short(unknown[0])}', but LCC does not start or end an override by date. The override would stay in "
            f"force. Remove the key, and delete the override when it ends. To keep the date as a note, write 'x-{_short(unknown[0])}'."
        )
    if unknown:
        return f"has an unknown key '{_short(unknown[0])}'. Known keys: {', '.join(sorted(_OVERRIDE_KEYS))}."
    decision = entry.get("decision", "warning")
    if not isinstance(decision, str) or decision not in _DECISIONS:
        return f"has the decision {_SHORT.repr(decision)}. Use pass, warning or violation (allow, review and deny mean the same)."
    return None


def _is_superseded_template(path: Path) -> bool:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return hashlib.sha256(content.encode("utf-8")).hexdigest() in _SUPERSEDED_TEMPLATES


def _context_list(context_data: dict[str, Any], key: str) -> list[str]:
    """Read a list such as ``deny``, together with its older spelling ``denied``."""
    values = _ensure_list(context_data.get(key))
    for alias, canonical in _LIST_KEY_ALIASES.items():
        if canonical == key:
            values.extend(item for item in _ensure_list(context_data.get(alias)) if item not in values)
    return values


def _with_canonical_keys(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a policy that only uses ``allow``, ``deny`` and ``review``."""
    contexts = {}
    for name, context_data in _contexts_by_name(data).items():
        canonical = {key: value for key, value in context_data.items() if key not in _LIST_KEY_ALIASES}
        for alias, key in _LIST_KEY_ALIASES.items():
            if alias in context_data:
                canonical[key] = _context_list(context_data, key)
        contexts[name] = canonical
    default_context = data.get("default_context")
    return {
        **data,
        "contexts": contexts,
        **({"default_context": as_text(default_context)} if default_context is not None else {}),
    }


@dataclass(frozen=True, order=True)
class _Severity:
    rank: int
    disposition: str


_ALLOW = _Severity(0, "allow")
_UNLISTED = _Severity(1, "unknown")
_REVIEW = _Severity(2, "review")
_DENY = _Severity(3, "deny")


@dataclass(frozen=True)
class _Verdict:
    severity: _Severity
    chosen: str
    alternatives: tuple[PolicyAlternative, ...]
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Rules:
    allow: list[str]
    deny: list[str]
    review: list[str]
    deny_reasons: dict[str, str]
    review_reasons: dict[str, str]
    preference: str
    preferred_order: list[str]
    may_choose: bool

    @classmethod
    def from_context(cls, context_data: dict[str, Any]) -> _Rules:
        return cls(
            allow=_context_list(context_data, "allow"),
            deny=_context_list(context_data, "deny"),
            review=_context_list(context_data, "review"),
            deny_reasons=_ensure_mapping(context_data.get("deny_reasons")),
            review_reasons=_ensure_mapping(context_data.get("review_reasons")),
            preference=str(context_data.get("dual_license_preference", "most_permissive")),
            preferred_order=_ensure_list(context_data.get("preferred_order")),
            may_choose=context_data.get("dual_license_mode", "choose") != "all",
        )

    def classify(self, name: str) -> _Severity:
        listed = self.listed(name)
        if listed == _ALLOW and (self.deny or self.review) and not is_known_name(name):
            # '*' says nothing about this license, and it can be one that the policy denies under another name.
            return _ALLOW if first_match(name, [item for item in self.allow if item.strip("*? ")]) else _REVIEW
        if listed:
            return listed
        # When an allow list is defined, anything outside it falls back to review.
        # Without one, a name that LCC does not know can still be a denied license.
        return _REVIEW if self.allow or not is_known_name(name) else _UNLISTED

    def listed(self, name: str, exception: str | None = None) -> _Severity | None:
        """What the lists say, or None when no rule names this license."""
        if first_match(name, self.deny, exception):
            return _DENY
        # The wider match gives way to an allow entry that names this exact license,
        # for example deny GPL-2.0 with allow GPL-2.0-or-later.
        allowed_by_name = self.allows_by_name(name, exception)
        if first_match(name, self.deny, exception, match_family=True) and not allowed_by_name:
            return _DENY
        if is_unresolved(name) or self.needs_review(name, exception):
            return _REVIEW
        if may_be_one_of(name, [*self.deny, *self.review]) and not allowed_by_name:
            return _REVIEW
        return _ALLOW if first_match(name, self.allow, exception) else None

    def allows_by_name(self, name: str, exception: str | None = None) -> bool:
        return first_match(name, _without_wildcard(self.allow), exception) is not None

    def needs_review(self, name: str, exception: str | None = None) -> bool:
        """Review beats allow, but allow LGPL-2.1-only beats review LGPL-*."""
        if first_match(name, _without_wildcard(self.review), exception):
            return True
        wide = first_match(name, self.review, exception, match_family=True)
        return wide is not None and not self.allows_by_name(name, exception)


def _without_wildcard(patterns: list[str]) -> list[str]:
    return [pattern for pattern in patterns if not any(sign in pattern for sign in "*?[")]


def _judge(text: str, rules: _Rules) -> _Verdict:
    """Judge one license expression."""
    try:
        return _judge_expression(parse_expression(text), rules)
    except ExpressionError:
        return _judge_free_text(text, rules)


def _judge_expression(expression: Expression, rules: _Rules) -> _Verdict:
    if isinstance(expression, License):
        return _judge_license(expression, rules)
    verdicts = [_judge_expression(term, rules) for term in expression.terms]
    alternatives = tuple(item for verdict in verdicts for item in verdict.alternatives)
    if expression.operator == "AND" or not rules.may_choose:
        worst = max(verdict.severity for verdict in verdicts)
        return _Verdict(
            worst,
            f" {expression.operator} ".join(
                f"({verdict.chosen})" if isinstance(term, Compound) and " " in verdict.chosen else verdict.chosen
                for term, verdict in zip(expression.terms, verdicts, strict=True)
            ),
            alternatives,
            tuple(reason for verdict in verdicts for reason in verdict.reasons),
        )
    best = min(verdict.severity for verdict in verdicts)
    candidates = {verdict.chosen: verdict for verdict in verdicts if verdict.severity == best}
    chosen, _ = _choose_license(list(candidates), rules.preference, rules.preferred_order)
    verdict = candidates[chosen or next(iter(candidates))]
    reasons = verdict.reasons
    if best != _DENY:
        reasons = (f"Chose {verdict.chosen} from '{expression}'.", *reasons)
    return _Verdict(best, verdict.chosen, alternatives, reasons)


def _judge_license(license_: License, rules: _Rules) -> _Verdict:
    name = str(license_)
    base, exception = split_exception(name)
    severity = rules.classify(base)
    if exception:
        # An exception adds to the license it is attached to. A rule that names
        # both parts wins; otherwise the license decides, if the exception is real.
        listed = rules.listed(base, exception)
        if listed in (_DENY, _ALLOW):
            severity = listed
        elif listed == _REVIEW:
            severity = max(severity, _REVIEW)
        elif severity < _REVIEW and not is_known_exception(exception):
            reason = f"{exception} is not a known SPDX exception. {name} requires manual review."
            return _Verdict(_REVIEW, name, (PolicyAlternative(name, "review", reason),), (reason,))
    return _leaf_verdict(name, base, severity, rules)


def _judge_free_text(text: str, rules: _Rules) -> _Verdict:
    """Judge text that is not an SPDX expression, such as ``MIT License``.

    It can be denied for any license it seems to name. It is only allowed by a
    pattern that matches the whole text, and only when it names a single license.
    """
    own_text = without_compatible(text)
    named = [*words(own_text), *sorted(gnu_names(own_text)), *(name for _, _, name in licenses_in(own_text))]
    denied = next((name for name in named if rules.listed(name) == _DENY), None)
    if denied:
        return _leaf_verdict(text, denied, _DENY, rules)
    severity = rules.classify(text)
    if severity < _REVIEW and not rules.allows_by_name(text):
        if own_text != text or may_be_compound(text) or any(rules.needs_review(name) for name in named):
            severity = _REVIEW
    return _leaf_verdict(text, text, severity, rules)


def _leaf_verdict(name: str, rule_name: str, severity: _Severity, rules: _Rules) -> _Verdict:
    reason = None
    if severity == _DENY:
        reason = _match_reason(rule_name, rules.deny_reasons) or f"{name} denied by policy."
    elif severity == _REVIEW:
        reason = _match_reason(rule_name, rules.review_reasons) or f"{name} requires manual review."
    return _Verdict(
        severity,
        name,
        (PolicyAlternative(license=name, disposition=severity.disposition, reason=reason),),
        (reason,) if reason else (),
    )


def _match_reason(license_id: str, reasons: dict[str, str]) -> str | None:
    pattern = first_match(license_id, reasons, match_family=True)
    return reasons[pattern] if pattern is not None else None


def _choose_license(
    candidates: Sequence[str],
    preference: str,
    preferred_order: Sequence[str],
) -> tuple[str | None, str | None]:
    if not candidates:
        return None, None
    if len(candidates) == 1:
        return candidates[0], "Single license available; selected by default."

    if preference == "prefer_order" and preferred_order:
        for pattern in preferred_order:
            for candidate in candidates:
                if first_match(candidate, [pattern]):
                    return candidate, f"Preferred order matched {pattern}."

    if preference == "avoid_copyleft":
        non_copyleft = [candidate for candidate in candidates if _license_category(candidate) != "strong_copyleft"]
        if non_copyleft:
            return non_copyleft[0], "Selected non-copyleft option based on preference."

    ranked = sorted(candidates, key=lambda item: _license_rank(_license_category(item)))
    chosen = ranked[0]
    return chosen, "Selected most permissive option available."


def _license_category(license_id: str) -> str:
    normalized = license_id.upper()
    copyleft_strong = ("AGPL", "GPL", "CC-BY-SA", "SSPL", "CDDL", "EPL")
    copyleft_weak = ("LGPL", "MPL", "CPL")
    restrictive = ("NONCOMMERCIAL", "NC-", "-NC", "RAIL", "PROPRIETARY")
    if any(token in normalized for token in copyleft_strong):
        return "strong_copyleft"
    if any(token in normalized for token in copyleft_weak):
        return "weak_copyleft"
    if any(token in normalized for token in restrictive):
        return "restricted"
    permissive = ("MIT", "APACHE", "BSD", "ISC", "CC0")
    if any(token in normalized for token in permissive):
        return "permissive"
    return "unknown"


def _license_rank(category: str) -> int:
    return {
        "permissive": 0,
        "weak_copyleft": 1,
        "unknown": 2,
        "restricted": 3,
        "strong_copyleft": 4,
    }.get(category, 2)


def _resolve_context_explanation(context_data: dict[str, object]) -> str | None:
    explanation = context_data.get("explanation")
    if isinstance(explanation, str):
        return explanation
    if isinstance(explanation, list):
        return " ".join(as_text(item) for item in explanation)
    return None
