"""A policy file must do what it says, seen through the CLI and its exit code.

Every test here is a way in which a denied or unknown license once got through
with exit code 0, or a valid policy that must keep working.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

import pytest
import yaml

from lcc.cli.main import main
from lcc.config import LCCConfig
from lcc.models import Component, ComponentType
from lcc.policy import PolicyError, PolicyManager, evaluate_policy
from lcc.resolution.registries import RegistryResolver

ROOT = Path(__file__).resolve().parents[2]
HEAD = "name: t\ndisclaimer: d\n"


class Project:
    """A folder to scan, with its own home folder."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def license(self, expression: str) -> None:
        self.write("LICENSE", f"SPDX-License-Identifier: {expression}\n")

    def no_settings(self) -> list[str]:
        """Use an empty config file. LCC finds the normal one before a test can change the home folder."""
        config = self.root.parent / "empty.yml"
        config.write_text("")
        return ["--config", str(config)]

    def scan(self, policy: str, *extra: str) -> tuple[int, str | None]:
        """Scan and return the exit code and the worst policy status."""
        report = self.root.parent / "report.json"
        report.unlink(missing_ok=True)
        code = main(
            ["scan", str(self.root), "--offline", "--format", "json", "--output", str(report), "--policy", policy, *extra]
        )
        if not report.exists():
            return code, None
        decisions = json.loads(report.read_text())["summary"]["context"]["policy"]["decisions"]
        statuses = {item["status"] for item in decisions}
        return code, next((status for status in ("violation", "warning", "pass") if status in statuses), None)


@pytest.fixture
def project(tmp_path, monkeypatch) -> Project:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LCC_POLICY_DIR", str(tmp_path / "home" / "policies"))
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.chdir(root)
    return Project(root)


def rules(body: str) -> str:
    """A policy with one context, ``production``."""
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return f"{HEAD}contexts:\n  production:\n{lines}"


def output(capsys) -> str:
    return " ".join(capsys.readouterr().out.split())


# --- Overrides -------------------------------------------------------------


@pytest.mark.parametrize("decision", ["violaton", "Violation", "denied", "true", "[deny]"])
def test_unknown_override_decision_is_rejected(project, capsys, decision):
    project.license("SSPL-1.0")
    project.write("p.yml", rules(f"deny: [SSPL-1.0]\noverrides:\n  LICENSE: {{decision: {decision}}}"))
    assert main(["policy", "validate", "p.yml"]) == 1
    assert "override for 'LICENSE'" in output(capsys)
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize(
    ("decision", "expected"),
    [
        ("violation", (2, "violation")),
        ("deny", (2, "violation")),
        ("warning", (0, "warning")),
        ("review", (0, "warning")),
        ("pass", (0, "pass")),
        ("allow", (0, "pass")),
    ],
)
def test_override_decisions(project, decision, expected):
    project.license("MIT")
    project.write("p.yml", rules(f"allow: [MIT]\noverrides:\n  LICENSE: {{decision: {decision}}}"))
    assert project.scan("p.yml") == expected


@pytest.mark.parametrize("entry", ["deny", "{decison: violation}", "[deny]"])
def test_override_that_cannot_be_read_is_rejected(project, entry):
    project.license("SSPL-1.0")
    project.write("p.yml", rules(f"deny: [SSPL-1.0]\noverrides:\n  LICENSE: {entry}"))
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize("entry", ["deny", {"decision": "nope"}, {"decision": None}])
def test_unchecked_override_is_a_violation(entry):
    policy = {"contexts": {"c": {"allow": ["MIT"], "overrides": {"a": entry}}}}
    assert evaluate_policy(policy, ["MIT"], component_name="a").status == "violation"


# --- List items ------------------------------------------------------------


@pytest.mark.parametrize("key", ["deny", "review", "denied"])
@pytest.mark.parametrize(
    ("item", "shown"),
    [
        ("GPL-3.0: strong copyleft", "'GPL-3.0': 'strong copyleft'"),
        ("'GPL-3.0, AGPL-3.0'", "'GPL-3.0, AGPL-3.0'"),
        ("GPL-3.0 OR AGPL-3.0", "'GPL-3.0 OR AGPL-3.0'"),
        ("GPL-3.0 AND AGPL-3.0", "'GPL-3.0 AND AGPL-3.0'"),
        ("GPL-3.0 AGPL-3.0", "'GPL-3.0 AGPL-3.0'"),
        ("GPL-*/AGPL-*", "'GPL-*/AGPL-*'"),
        ("[GPL-3.0]", "['GPL-3.0']"),
        ("3.0", "3.0"),
        ("", "None"),
    ],
)
def test_list_item_that_is_not_one_license_is_rejected(project, capsys, key, item, shown):
    project.license("GPL-3.0-only")
    project.write("p.yml", rules(f"allow: ['*']\n{key}:\n  - {item}"))
    assert main(["policy", "validate", "p.yml"]) == 1
    assert shown in output(capsys)
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize("item", ["GPL-3.0 - strong copyleft", "GPL-3.0 (copyleft)", "GPL v3 no SaaS", "Classpath-exception-2.0"])
def test_denied_item_with_other_words_is_rejected(project, item):
    project.license("GPL-3.0-only")
    project.write("p.yml", rules(f"allow: ['*']\ndeny:\n  - {item}"))
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize(
    "item",
    [
        "GPL-2.0-only WITH Classpath-exception-2.0",
        "Apache-2.0 WITH *",
        "Apache License, Version 2.0",
        "GNU General Public License v2 or later (GPLv2+)",
        'BSD 3-Clause "New" or "Revised" License',
        "Historical Permission Notice and Disclaimer (HPND)",
        "zlib/libpng License",
        "Other/Proprietary License",
        "Proprietary-CompanyName",
        "UNKNOWN",
        "openrail++",
        "MIT License",
    ],
)
@pytest.mark.parametrize("key", ["allow", "deny", "review"])
def test_single_license_names_stay_valid(project, key, item):
    project.write("p.yml", yaml.safe_dump({"name": "t", "disclaimer": "d", "contexts": {"c": {key: [item]}}}))
    assert main(["policy", "validate", "p.yml"]) == 0


@pytest.mark.parametrize("item", ["MIT/X11", "'Acme, Inc. Proprietary'", "GPL-3.0, AGPL-3.0", "MIT OR Apache-2.0", "MIT - ours"])
def test_any_text_is_accepted_in_allow(project, item):
    """An allow entry that matches nothing lets nothing through."""
    project.write("p.yml", rules(f"allow:\n  - MIT\n  - {item}\ndeny: [GPL-3.0]"))
    project.license("MIT")
    assert project.scan("p.yml") == (0, "pass")
    project.license("GPL-3.0-only")
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize(
    ("item", "denied"),
    [
        ("GPL-2.0-with-classpath-exception", "GPL-2.0-with-classpath-exception"),
        ("GPL-2.0-with-GCC-exception", "GPL-2.0-only WITH GCC-exception-2.0"),
        ("GPL-3.0-with-autoconf-exception", "GPL-3.0-with-autoconf-exception"),
        ("MPL-2.0-no-copyleft-exception", "MPL-2.0-no-copyleft-exception"),
        ("eCos-2.0", "eCos-2.0"),
        ("Acme, Inc. Proprietary", "Acme, Inc. Proprietary"),
        ("MIT/X11", "MIT"),
    ],
)
def test_denied_item_with_an_unusual_name_works(project, item, denied):
    project.license(denied)
    project.write("p.yml", rules(f"allow: ['*']\ndeny: ['{item}']\ndeny_reasons: {{'{item}': no}}"))
    assert main(["policy", "validate", "p.yml"]) == 0
    assert project.scan("p.yml") == (2, "violation")


# --- Context names ---------------------------------------------------------


@pytest.mark.parametrize("name", ["2024", "1.0", "1.10", "on", "no", "0x10", "2024-01-01", "null", "production"])
@pytest.mark.parametrize("default", [True, False])
def test_context_name_is_read_as_it_is_written(project, name, default):
    project.license("SSPL-1.0")
    first = f"default_context: {name}\n" if default and name != "null" else ""
    project.write("p.yml", f"{HEAD}{first}contexts:\n  {name}:\n    deny: [SSPL-1.0]\n  other: {{allow: ['*']}}\n")
    assert main(["policy", "validate", "p.yml"]) == 0
    assert project.scan("p.yml") == (2, "violation")
    assert project.scan("p.yml", "--context", name) == (2, "violation")
    assert project.scan("p.yml", "--context", "other") == (0, "pass")
    assert main(["policy", "import", "p.yml"]) == 0
    assert project.scan("t", "--context", name) == (2, "violation")


def test_context_names_from_an_anchor_and_in_one_line(project):
    project.license("SSPL-1.0")
    base = "x-base: &base {2023: {deny: [SSPL-1.0]}}\n"
    project.write("p.yml", f"{HEAD}{base}contexts:\n  <<: *base\n  on: {{allow: ['*']}}\n")
    assert project.scan("p.yml", "--context", "2023") == (2, "violation")
    assert project.scan("p.yml", "--context", "on") == (0, "pass")


@pytest.mark.parametrize("second", ["'2024'", '"2024"', "2024"])
def test_two_contexts_with_the_same_name_are_an_error(project, capsys, second):
    project.license("SSPL-1.0")
    project.write("p.yml", f"{HEAD}contexts:\n  2024: {{deny: [SSPL-1.0]}}\n  {second}: {{allow: ['*']}}\n")
    assert main(["policy", "validate", "p.yml"]) == 1
    assert "'2024' is repeated" in output(capsys)
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize("name", [2024, 1.0, True, "c"])
@pytest.mark.parametrize("use_name", [False, True])
def test_direct_evaluation_reads_the_rules_of_any_context(name, use_name):
    policy = {"contexts": {name: {"deny": ["SSPL-1.0"]}}}
    assert evaluate_policy(policy, ["SSPL-1.0"], context=str(name) if use_name else None).status == "violation"


@pytest.mark.parametrize(
    "contexts", [None, {}, ["c"], {"c": None}, {"c": {}}, {1: {"deny": ["MIT"]}, "1": {"allow": ["*"]}}]
)
def test_direct_evaluation_without_rules_does_not_pass(contexts):
    with pytest.raises(PolicyError):
        evaluate_policy({"contexts": contexts}, ["SSPL-1.0"])


# --- Keys ------------------------------------------------------------------


INFORMATION = [
    "owner: a", "notes: b", "description: c", "approved_by: d", "created_by: e", "updated_at: 2026-01-01",
    "date: 2026-01-01", "ticket: f", "changelog: [g]", "type: huggingface",
]  # fmt: skip


@pytest.mark.parametrize("place", ["top", "context", "override"])
def test_information_keys_are_accepted(project, place):
    project.license("SSPL-1.0")
    lines = {
        "top": ["deny: [SSPL-1.0]"],
        "context": ["deny: [SSPL-1.0]", *INFORMATION],
        "override": ["allow: ['*']", "overrides:", "  LICENSE:", "    decision: violation", *(f"    {line}" for line in INFORMATION)],
    }[place]
    extra = [line for line in INFORMATION if place == "top"]
    project.write("p.yml", "".join(f"{line}\n" for line in extra) + rules("\n".join(lines)))
    assert main(["policy", "validate", "p.yml"]) == 0
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize(
    "key", ["expires", "expiry", "expires_at", "expiration_date", "valid_until", "until", "end_date", "effective_date"]
)
def test_override_with_a_date_limit_is_rejected(project, capsys, key):
    project.license("SSPL-1.0")
    project.write("p.yml", rules(f"deny: [SSPL-1.0]\noverrides:\n  LICENSE: {{decision: pass, {key}: 2020-01-01}}"))
    assert main(["policy", "validate", "p.yml"]) == 1
    assert "does not start or end an override by date" in output(capsys)
    assert project.scan("p.yml") == (1, None)


def test_status_is_not_a_decision(project):
    project.license("SSPL-1.0")
    project.write("p.yml", rules("deny: [SSPL-1.0]\noverrides:\n  LICENSE: {status: violation}"))
    assert project.scan("p.yml") == (1, None)


def test_empty_context_is_an_error_only_when_it_is_used(project, capsys):
    project.license("SSPL-1.0")
    project.write("p.yml", rules("deny: [SSPL-1.0]") + "  later: {allow: [], deny: []}\n")
    assert main(["policy", "validate", "p.yml"]) == 0
    assert "Context 'later' has no rules" in output(capsys)
    assert project.scan("p.yml") == (2, "violation")
    assert project.scan("p.yml", "--context", "later") == (1, None)


def merged(first: str, second: str, lines: str) -> str:
    return f"{HEAD}x-a: &a {first}\nx-b: &b {second}\ncontexts:\n  c:\n{lines}"


def test_two_merge_lines_are_an_error(project, capsys):
    """PyYAML reads only the last one, so the deny list of the first one would be lost."""
    project.license("SSPL-1.0")
    project.write("p.yml", merged("{deny: [SSPL-1.0]}", "{review: [MIT]}", "    <<: *a\n    <<: *b\n"))
    assert project.scan("p.yml") == (1, None)
    assert "'<<' is repeated" in output(capsys)


def test_one_merge_line_with_a_list_reads_all_of_it(project):
    project.write("p.yml", merged("{deny: [SSPL-1.0]}", "{review: [MIT]}", "    <<: [*a, *b]\n"))
    for name, expected in {"SSPL-1.0": (2, "violation"), "MIT": (0, "warning")}.items():
        project.license(name)
        assert project.scan("p.yml") == expected


def test_merging_two_deny_lists_is_an_error(project, capsys):
    """YAML keeps one of them."""
    project.license("SSPL-1.0")
    project.write("p.yml", merged("{deny: [GPL-3.0]}", "{deny: [SSPL-1.0]}", "    <<: [*a, *b]\n"))
    assert project.scan("p.yml") == (1, None)
    assert "merges two 'deny' entries" in output(capsys)


def test_anchor_holder_at_the_top_level_needs_the_prefix(project, capsys):
    project.license("SSPL-1.0")
    text = HEAD + "defaults: &d {deny: [SSPL-1.0]}\ncontexts:\n  c: {<<: *d}\n"
    project.write("p.yml", text)
    assert main(["policy", "validate", "p.yml"]) == 1
    assert "'x-defaults'" in output(capsys)
    project.write("p.yml", text.replace("defaults", "x-defaults"))
    assert project.scan("p.yml") == (2, "violation")


def test_misspelt_top_level_key_is_rejected(project, capsys):
    project.license("GPL-3.0-only")
    contexts = "contexts:\n  dev: {allow: ['*']}\n  production: {deny: [GPL-3.0]}\n"
    project.write("p.yml", f"{HEAD}default_contxt: production\n{contexts}")
    assert main(["policy", "validate", "p.yml"]) == 1
    assert "default_contxt" in output(capsys)
    assert project.scan("p.yml") == (1, None)


REPEATED = {
    "p.yml": rules("allow: ['*']\ndeny: [GPL-3.0]\ndeny: [SSPL-1.0]"),
    "p.json": '{"name": "t", "disclaimer": "d", "contexts": {"c": {"deny": ["GPL-3.0"], "deny": ["SSPL-1.0"]}}}',
}


@pytest.mark.parametrize("name", REPEATED)
def test_repeated_key_is_rejected(project, capsys, name):
    project.license("GPL-3.0-only")
    project.write(name, REPEATED[name])
    assert main(["policy", "validate", name]) == 1
    assert "'deny' is repeated" in output(capsys)
    assert project.scan(name) == (1, None)


def test_context_without_rules_is_rejected(project):
    project.license("SSPL-1.0")
    project.write("p.yml", rules("description: todo\ndeny:"))
    assert project.scan("p.yml") == (1, None)


def test_metadata_anchors_and_private_keys_are_accepted(project):
    project.license("GPL-3.0-only")
    project.write(
        "p.yml",
        HEAD
        + "version: '1'\nauthor: a\nowner: b\ntags: [x]\nlast_updated: 2026-01-01\nx-ticket: LEGAL-1\n"
        + "default_context: production\ncontexts:\n  _base: &base\n    allow: [MIT]\n    deny: [GPL-3.0]\n"
        + "  production:\n    <<: *base\n    allow: ['*']\n  dev:\n    <<: *base\n",
    )
    assert project.scan("p.yml") == (2, "violation")


def test_policies_in_the_repository_and_the_guide_are_valid(project):
    files = [*(ROOT / "policy" / "templates").glob("*.yaml"), *(ROOT / "src/lcc/data/policies").glob("*.y*ml")]
    assert len(files) > 10
    guide = (ROOT / "docs" / "guides" / "policies.md").read_text(encoding="utf-8")
    example = re.search(r"### Complete Example.*?```yaml\n(.*?)```", guide, re.DOTALL)
    files.append(project.write("guide.yaml", example.group(1)))
    for path in files:
        assert main(["policy", "validate", str(path)]) == 0, path
    project.license("GPL-3.0-only")
    assert project.scan("guide.yaml", "--context", "production") == (2, "violation")
    assert project.scan("guide.yaml", "--context", "development") == (0, "warning")


# --- GNU names -------------------------------------------------------------

GPL3 = [
    "GPLv3", "GPLv3+", "GPL-3", "GPL 3.0", "GPL3", "GPL v3", "GNU GPLv3", "GPL-3.0.", "GPL\u20113.0", "GPL\u00a03.0",
    "GPL (>= 3)", "MIT AND GPLv3", "MIT AND GPL 3.0", "GPL-3.0-with-GCC-exception", "GPL-3.0-with-autoconf-exception",
    "GNU General Public License v3", "GNU General Public License v3 (GPLv3)",
    "GNU General Public License v3 or later", "GNU General Public License v3 or later (GPLv3+)",
    "GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007",
]  # fmt: skip
OTHER_GNU = {
    "LGPLv2.1": "LGPL-2.1",
    "LGPLv2.1+": "LGPL-2.1",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0",
    "AGPLv3": "AGPL-3.0",
    "GNU Affero General Public License v3": "AGPL-3.0",
    "GNU Affero General Public License v3 or later (AGPLv3+)": "AGPL-3.0",
    "GPL-2.0-with-classpath-exception": "GPL-2.0",
    "GNU Library or Lesser General Public License (LGPL)": "LGPL-*",
    "GNU Free Documentation License (FDL)": "GFDL-*",
}


@pytest.mark.parametrize(("name", "denied"), [*((name, "GPL-3.0") for name in GPL3), *OTHER_GNU.items()])
@pytest.mark.parametrize("allow", ["", "allow: ['*']\n"])
def test_gnu_names_are_denied(project, name, denied, allow):
    project.license(name)
    project.write("p.yml", rules(f"{allow}deny: [{denied!r}]"))
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize(
    ("policy", "context"), [("permissive", "saas"), ("ai-ml-strict", "production"), ("ai-ml-permissive", "commercial")]
)
@pytest.mark.parametrize("name", ["AGPLv3", "GNU Affero General Public License v3", "GPLv3", "GNU General Public License v3 (GPLv3)"])
def test_bundled_policies_deny_gnu_names(project, policy, context, name):
    project.license(name)
    assert project.scan(policy, "--context", context) == (2, "violation")


@pytest.mark.parametrize("denied", ["GPLv3", "GPLv3*", "GPL-3", "GPL 3.0", "GPL", "GNU General Public License v3 (GPLv3)"])
def test_a_deny_rule_can_use_any_of_these_names(project, denied):
    project.license("GPL-3.0-only")
    project.write("p.yml", rules(f"allow: ['*']\ndeny: [{denied!r}]"))
    assert project.scan("p.yml") == (2, "violation")


def test_different_gnu_licenses_stay_apart(project):
    project.write("p.yml", rules("allow: [GPL-2.0, LGPL-3.0]\ndeny: [GPL-3.0]"))
    expected_status = {
        "GPLv2": "pass",
        "GNU General Public License v2 (GPLv2)": "pass",
        "LGPLv3": "pass",
        "GPLv2+": "warning",
        "GPLv3": "violation",
    }
    for name, expected in expected_status.items():
        project.license(name)
        assert project.scan("p.yml")[1] == expected, name


@pytest.mark.parametrize("info", [
    {"license": "GPLv3+"},
    {"license": "GNU GPL v3"},
    {"license": "", "classifiers": ["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]},
    {"license": None, "classifiers": ["License :: OSI Approved :: GNU General Public License v3 or later (GPLv3+)"]},
])  # fmt: skip
def test_names_from_the_pypi_resolver_are_denied(info):
    class Answer(dict):
        def get(self, key, default=None):
            return {"info": info}

    component = Component(name="a", version="1.0", type=ComponentType.PYTHON)
    evidence = RegistryResolver(Answer(), LCCConfig()).resolve(component)
    policy = {"contexts": {"c": {"allow": ["*"], "deny": ["GPL-3.0"]}}}
    assert evaluate_policy(policy, [item.license_expression for item in evidence]).status == "violation"


# A tag with one of these names does not identify the license, so the exit code is 2 without a violation too.
UNREAD_TAGS = {
    "UNLICENSED", "BSL", "Made-Up-1.0", "Some License", "Acme Research License", "MIT (GPL compatible)",
    "MIT, compatible with the GPLv3", "Licensed under GPL-3.0",
}  # fmt: skip


@pytest.mark.parametrize("name", ["UNLICENSED", "LicenseRef-Commercial", "BSL", "Made-Up-1.0", "Some License"])
def test_unknown_name_is_a_warning_when_there_is_only_a_deny_list(project, name):
    project.license(name)
    project.write("p.yml", rules("deny: [SSPL-1.0]"))
    assert project.scan("p.yml") == (2 if name in UNREAD_TAGS else 0, "warning")


@pytest.mark.parametrize(
    ("text", "denied"),
    [
        ("GNU GENERAL PUBLIC LICENSE\n", "GPL-3.0"),
        ("SPDX-License-Identifier: SSPL\n", "SSPL-1.0"),
    ],
)
def test_name_without_a_version_is_a_warning_when_a_version_is_denied(project, text, denied):
    project.write("LICENSE", text)
    project.write("p.yml", rules(f"allow: ['*']\ndeny: [{denied}]"))
    assert project.scan("p.yml") == (0, "warning")


@pytest.mark.parametrize(
    ("text", "denied"),
    [
        ("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", "GPL-3.0"),
        ("Creative Commons Attribution-NonCommercial 4.0 International\n", "CC-BY-NC-4.0"),
    ],
)
def test_license_title_with_its_version_is_denied(project, text, denied):
    project.write("LICENSE", text)
    project.write("p.yml", rules(f"allow: ['*']\ndeny: [{denied}]"))
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize("name", ["MIT", "Zlib", "GPLv2", "GPL-2.0+", "LicenseRef-llama-3.1", "MIT AND Zlib", "GPL"])
def test_known_name_still_passes_when_there_is_only_a_deny_list(project, name):
    project.license(name)
    project.write("p.yml", rules("deny: [SSPL-1.0]"))
    assert project.scan("p.yml") == (0, "pass")


# --- Other names -----------------------------------------------------------

OTHER_NAMES = {
    "Mozilla Public License 2.0": "MPL-2.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "MPLv2": "MPL-2.0",
    "MPL-2.0.0": "MPL-2.0",
    "SSPLv1": "SSPL-1.0",
    "Server Side Public License": "SSPL-1.0",
    "Server Side Public License, v 1": "SSPL-1.0",
    "GNU Affero Public License v3": "AGPL-3.0",
    "GPL-3.0.0": "GPL-3.0",
    "GNU Public License v3": "GPL-3.0",
    "Eclipse Public License 2.0 (EPL-2.0)": "EPL-*",
    "European Union Public Licence 1.2 (EUPL 1.2)": "EUPL-1.2",
    "Common Development and Distribution License 1.0 (CDDL-1.0)": "CDDL-1.0",
    "Business Source License 1.1": "BUSL-1.1",
    "CC BY-NC 4.0": "CC-BY-NC-4.0",
    "Creative Commons Attribution-NonCommercial 4.0 International": "CC-BY-NC-4.0",
    "Licensed under the Mozilla Public License, v. 2.0": "MPL-2.0",
    "Mozilla Public License 1.1 (MPL 1.1)": "Mozilla Public License 1.1",
    "MPL-1.1": "Mozilla Public License 1.1",
}


@pytest.mark.parametrize(("name", "denied"), OTHER_NAMES.items())
@pytest.mark.parametrize("allow", ["", "allow: ['*']\n"])
def test_other_names_are_denied(project, name, denied, allow):
    project.license(name)
    project.write("p.yml", rules(f"{allow}deny: [{denied!r}]"))
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize(
    ("name", "denied"),
    [
        ("SSPL", "SSPL-1.0"),
        ("Mozilla Public License", "MPL-2.0"),
        ("BSD License", "BSD-4-Clause"),
        ("Python Software Foundation License", "Python-2.0"),
        ("BSL", "BUSL-1.1"),
        ("Acme Research License", "SSPL-1.0"),
        ("LicenseRef-Commercial", "SSPL-1.0"),
        ("MIT (GPL compatible)", "GPL-*"),
        ("MIT, compatible with the GPLv3", "GPL-3.0"),
    ],
)
@pytest.mark.parametrize("allow", ["", "allow: ['*']\n"])
def test_name_that_can_be_the_denied_license_is_a_warning(project, name, denied, allow):
    project.license(name)
    project.write("p.yml", rules(f"{allow}deny: [{denied}]"))
    assert project.scan("p.yml") == (2 if name in UNREAD_TAGS else 0, "warning")


def test_compatible_hides_only_the_license_before_it():
    policy = {"contexts": {"c": {"allow": ["*"], "deny": ["GPL-*"]}}}
    assert evaluate_policy(policy, ["GPL-3.0 (MIT compatible)"]).status == "violation"
    assert evaluate_policy(policy, ["MIT/GPL compatible"]).status == "warning"


@pytest.mark.parametrize(
    "name",
    [
        "MIT License",
        "BSD License",
        "Apache Software License",
        "ISC License (ISCL)",
        "Mozilla Public License 2.0 (MPL 2.0)",
        "Python Software Foundation License",
        "The Unlicense (Unlicense)",
        "zlib/libpng License",
        "GPL",
    ],
)
@pytest.mark.parametrize("allow", ["", "allow: ['*']\n"])
def test_common_names_are_known(project, name, allow):
    project.license(name)
    project.write("p.yml", rules(f"{allow}deny: [SSPL-1.0]"))
    assert project.scan("p.yml") == (0, "pass")


@pytest.mark.parametrize("body", ["allow: ['*', 'Acme-*']\ndeny: [SSPL-1.0]", "allow: ['*']"])
def test_unknown_name_passes_if_it_is_allowed_by_name_or_nothing_is_denied(project, body):
    project.license("LicenseRef-Acme-1")
    project.write("p.yml", rules(body))
    assert project.scan("p.yml") == (0, "pass")


GFDL_FORMS = ["only", "or-later", "no-invariants-only", "no-invariants-or-later", "invariants-only", "invariants-or-later"]


@pytest.mark.parametrize(
    ("name", "denied"),
    [
        *((f"GFDL-1.3-{form}", "GFDL-1.3") for form in GFDL_FORMS),
        ("GFDL-1.3-no-invariants-only", "GFDL-1.3-no-invariants"),
        ("CC-BY-NC-3.0-DE", "CC-BY-NC-3.0"),
        ("CC-BY-SA-2.1-JP", "CC-BY-SA-2.1"),
        ("OFL-1.1-RFN", "OFL-1.1"),
        ("Artistic-1.0-Perl", "Artistic-1.0"),
        ("QPL-1.0-INRIA-2004", "QPL-1.0"),
        ("FSL-1.1-MIT", "FSL-1.1"),
        ("LPPL-1.3c", "LPPL-1.3"),
        ("MPL-2.0-no-copyleft-exception", "MPL-2.0"),
    ],
)
@pytest.mark.parametrize("allow", ["", "allow: ['*']\n"])
def test_denied_version_covers_all_its_forms(project, name, denied, allow):
    project.license(name)
    project.write("p.yml", rules(f"{allow}deny: [{denied}]"))
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize(
    ("name", "denied"),
    [
        ("BSD-3-Clause-Clear", "BSD-3-Clause"),
        ("GFDL-1.3-or-later", "GFDL-1.3-only"),
        ("GFDL-1.2-only", "GFDL-1.3"),
        ("Python-2.0.1", "Python-2.0"),
    ],
)
def test_other_licenses_are_not_denied(project, name, denied):
    project.license(name)
    project.write("p.yml", rules(f"allow: ['*']\ndeny: [{denied}]"))
    assert project.scan("p.yml") == (0, "pass")


# --- Exceptions ------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "GPL-2.0 WITH Classpath-exception-2.0",
    "GPLv2 WITH classpath-exception-2.0",
    "GPL-2.0-with-classpath-exception",
])  # fmt: skip
def test_denied_exception_matches_every_spelling_of_its_license(project, name):
    project.license(name)
    project.write("p.yml", rules("allow: ['*']\ndeny: ['GPL-2.0-only WITH Classpath-exception-2.0']"))
    assert project.scan("p.yml") == (2, "violation")


@pytest.mark.parametrize("name", ["GPL-2.0-only", "GPL-2.0-only WITH GCC-exception-2.0", "GPL-3.0-only WITH Classpath-exception-2.0"])
def test_denied_exception_does_not_match_other_licenses(project, name):
    project.license(name)
    project.write("p.yml", rules("allow: ['*']\ndeny: ['GPL-2.0-only WITH Classpath-exception-2.0']"))
    assert project.scan("p.yml") == (0, "pass")


# --- Review and allow ------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "body", "expected"),
    [
        ("GPL-3.0-only", "allow: ['*']\nreview: [GPL-*]", "warning"),
        ("GPLv3", "allow: ['*']\nreview: [GPL-3.0]", "warning"),
        ("GPL-3.0-or-later", "allow: [GPL-*]\nreview: [GPL-3.0]", "warning"),
        ("LGPL-2.1-only", "allow: [LGPL-*]\nreview: [LGPL-2.1-only]", "warning"),
        ("MIT", "allow: [MIT]\nreview: [MIT]", "warning"),
        ("GPL", "allow: ['*']\nreview: [GPL-3.0]", "warning"),
        ("Licensed under GPL-3.0", "allow: ['*']\nreview: [GPL-3.0]", "warning"),
        ("MIT AND GPL-3.0-only", "allow: ['*']\nreview: [GPL-*]", "warning"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "allow: ['*']\nreview: ['GPL-2.0 WITH *']", "warning"),
    ],
)
def test_review_beats_allow(project, name, body, expected):
    project.license(name)
    project.write("p.yml", rules(body))
    assert project.scan("p.yml") == (2 if name in UNREAD_TAGS else 0, expected)


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("LGPL-2.1-only", "allow: [LGPL-2.1-only]\nreview: [LGPL-*]"),
        ("LGPLv2.1", "allow: [LGPL-2.1]\nreview: [LGPL]"),
        ("GPL-2.0-or-later", "allow: [GPL-2.0-or-later]\nreview: [GPL-2.0]"),
        ("MIT OR GPL-3.0-only", "allow: ['*']\nreview: [GPL-*]"),
        ("LGPL-3.0-only", "allow: ['*']\nreview: [GPL-*]"),
    ],
)
def test_allow_by_name_beats_a_wider_review_rule(project, name, body):
    project.license(name)
    project.write("p.yml", rules(body))
    assert project.scan("p.yml") == (0, "pass")


def test_deny_beats_review_and_allow(project):
    project.license("GPL-3.0-only")
    project.write("p.yml", rules("allow: ['*']\nreview: [GPL-3.0]\ndeny: [GPL-*]"))
    assert project.scan("p.yml") == (2, "violation")


# --- Reasons ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "name", "target"),
    [
        ("allow: ['*']\ndeny: [GPL-3.0]\ndeny_reasons: {SSPL-1.0: no}", "SSPL-1.0", "deny"),
        ("allow: [MIT]\ndeny_reasons: {SSPL-1.0: no}", "SSPL-1.0", "deny"),
        ("deny: [GPL-3.0-only]\ndeny_reasons: {AGPL-*: no}", "AGPL-*", "deny"),
        ("deny: [GPL-3.0]\nreview_reasons: {SSPL-1.0: look}", "SSPL-1.0", "review"),
        ("allow: ['*']\nreview: [GPL-*]\nreview_reasons: {SSPL-1.0: look}", "SSPL-1.0", "review"),
    ],
)
def test_reason_for_a_license_that_no_list_names_is_rejected(project, capsys, body, name, target):
    project.license("SSPL-1.0")
    project.write("p.yml", rules(body))
    assert main(["policy", "validate", "p.yml"]) == 1
    text = output(capsys)
    assert f"'{name}'" in text and f"Add it to '{target}'" in text
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize(
    "body",
    [
        "deny: [GPL-3.0]\ndeny_reasons: {GPL-*: no}",
        "deny: [GPL-*]\ndeny_reasons: {GPL-3.0-only: no, GPLv2: no}",
        "deny: [GPL-3.0]\ndeny_reasons: {GPL-3.0-or-later: no}",
        "denied: [GPLv3]\ndeny_reasons: {GPL-3.0: no}",
        "deny: ['GPL-2.0-only WITH Classpath-exception-2.0']\ndeny_reasons: {GPL-2.0 WITH Classpath-exception-2.0: no}",
        # policy/templates/government.yaml says why a license in review must not be used elsewhere.
        "allow: [MIT]\nreview: [SSPL-1.0]\ndeny_reasons: {SSPL-1.0: only for prototypes}",
        # A license that is not on the allow list needs review, and the scan shows this reason.
        "allow: [MIT]\nreview_reasons: {Unlicense: ask legal, UNKNOWN: look it up}",
    ],
)
def test_reason_for_a_listed_license_is_accepted(project, body):
    project.write("p.yml", rules(body))
    assert main(["policy", "validate", "p.yml"]) == 0


# --- Empty values ----------------------------------------------------------


@pytest.mark.parametrize("empty", ["", "  "])
@pytest.mark.parametrize("option", ["--policy", "--context"])
def test_empty_option_is_an_error(project, capsys, option, empty):
    project.license("SSPL-1.0")
    values = {"--policy": "permissive", "--context": "saas", option: empty}
    assert project.scan(values["--policy"], "--context", values["--context"]) == (1, None)
    assert f"({option}) is empty" in output(capsys)


def test_empty_context_without_a_policy_is_an_error(project):
    project.license("MIT")
    assert main([*project.no_settings(), "scan", ".", "--offline", "--context", ""]) == 1


def test_empty_option_is_an_error_in_the_other_commands(project, capsys):
    report = str(project.write("r.json", '{"findings": [{"component": {"name": "a"}, "resolved_license": "MIT"}]}'))
    assert main(["policy", "test", "permissive", report, "--context", ""]) == 1
    assert main(["interactive", "--report", report, "--policy", ""]) == 1
    assert main(["interactive", "--report", report, "--context", ""]) == 1
    assert main(["queue", "submit", ".", "--policy", ""]) == 1
    assert output(capsys).count("is empty") == 4


@pytest.mark.parametrize("setting", ['active_policy: ""', "active_policy:", 'policy_context: ""', "policy_context:"])
def test_empty_setting_in_the_config_file_is_an_error(project, capsys, setting):
    project.license("SSPL-1.0")
    config = project.root.parent / "config.yml"
    config.write_text(f"{setting}\n")
    assert main(["--config", str(config), "scan", ".", "--offline"]) == 1
    assert setting.split(":")[0] in output(capsys)
    # A value on the command line is used instead.
    options = ["--policy", "permissive", "--context", "saas"]
    assert main(["--config", str(config), "scan", ".", "--offline", *options]) == 2


def test_empty_context_from_the_environment_is_an_error(project):
    project.license("MIT")
    # LCCConfig reads this variable once, when the module is imported, so use a new process.
    env = {**os.environ, "LCC_POLICY_CONTEXT": ""}
    command = [sys.executable, "-m", "lcc.cli.main", "scan", ".", "--offline", "--policy", "permissive"]
    result = subprocess.run(command, env=env, capture_output=True, text=True)
    assert result.returncode == 1
    assert "LCC_POLICY_CONTEXT" in result.stdout


def test_empty_policy_folder_setting_is_an_error(project, monkeypatch, capsys):
    monkeypatch.setenv("LCC_POLICY_DIR", "")
    project.license("SSPL-1.0")
    project.write("mine.yml", rules("allow: ['*']"))
    assert project.scan("mine") == (1, None)
    assert main(["policy", "list"]) == 1
    assert "LCC_POLICY_DIR" in output(capsys)
    assert sorted(path.name for path in project.root.iterdir()) == ["LICENSE", "mine.yml"]


def test_values_that_are_not_given_keep_working(project):
    project.license("SSPL-1.0")
    assert main([*project.no_settings(), "scan", ".", "--offline"]) == 0
    assert project.scan("permissive") == (2, "violation")


# --- Names that are paths --------------------------------------------------


def files_outside(project: Project) -> set[str]:
    """Every file under the test folder that is not in the policy folder."""
    top = project.root.parent
    return {
        str(path.relative_to(top))
        for path in top.rglob("*")
        if path.is_file() and not path.is_relative_to(top / "home" / "policies")
    }


@pytest.mark.parametrize("name", ["../x", "../../project/x", "sub/../../x", "..", "ABSOLUTE"])
def test_policy_name_cannot_leave_the_policy_folder(project, capsys, name):
    name = str(project.root / "x") if name == "ABSOLUTE" else name
    main(["policy", "list"])
    before = files_outside(project)
    assert main(["policy", "create", "--name", name]) == 1
    assert "is not a policy name" in output(capsys)
    assert files_outside(project) == before


@pytest.mark.parametrize("name", ["../x", "../../project/x", "ABSOLUTE"])
def test_files_outside_the_policy_folder_are_not_read_or_deleted(project, capsys, name):
    """The policies below are valid and exist, but they are not in the policy folder."""
    main(["policy", "list"])
    inside = project.write("x.yaml", rules("allow: ['*']"))
    beside = project.write("../home/x.yaml", rules("allow: ['*']"))
    report = str(project.write("r.json", '{"findings": [{"component": {"name": "a"}, "resolved_license": "MIT"}]}'))
    name = str(project.root / "x") if name == "ABSOLUTE" else name
    for command in (["show", name], ["apply", name], ["test", name, report], ["export", name, "out"], ["delete", name, "--yes"]):
        capsys.readouterr()
        assert main(["policy", *command]) == 1, command
        assert "is not a policy name" in output(capsys), command
    assert inside.exists() and beside.exists()


@pytest.mark.parametrize("name", ["../x", "..", "ABSOLUTE", "a/b"])
def test_imported_policy_name_cannot_leave_the_policy_folder(project, capsys, name):
    main(["policy", "list"])
    name = str(project.root / "x") if name == "ABSOLUTE" else name
    source = project.write("in.yml", rules("deny: [MIT]").replace("name: t", f"name: {name}"))
    before = files_outside(project)
    assert main(["policy", "import", str(source)]) == 1
    assert "is not a policy name" in output(capsys)
    assert files_outside(project) == before


@pytest.mark.skipif(os.name == "nt", reason="links need extra rights on Windows")
def test_linked_policy_folder_and_linked_policy_file_work(project, monkeypatch):
    shared = project.root.parent / "shared"
    (shared / "policies").mkdir(parents=True)
    (shared / "team.yml").write_text(rules("deny: [SSPL-1.0]"))
    (shared / "policies" / "team.yml").symlink_to(shared / "team.yml")
    link = project.root.parent / "link"
    link.symlink_to(shared / "policies")
    monkeypatch.setenv("LCC_POLICY_DIR", str(link))
    project.license("SSPL-1.0")
    assert project.scan("team") == (2, "violation")
    assert main(["policy", "create", "--name", "mine"]) == 0
    assert (shared / "policies" / "mine.yaml").exists()


# --- YAML anchors ----------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "contexts: &c\n  production: *c\n",
        "contexts:\n  production:\n    deny: &d [GPL-3.0, *d]\n",
        "contexts:\n  production: {deny: " + "[" * 5000 + "]" * 5000 + "}\n",
    ],
)
def test_endless_or_very_deep_yaml_is_an_error(project, capsys, text):
    project.license("GPL-3.0-only")
    project.write("p.yml", HEAD + text)
    assert project.scan("p.yml") == (1, None)
    assert "could not be read" in output(capsys)


def test_shared_anchors_are_read_once(project):
    levels = ["x-0: &a0 [MIT, MIT]"] + [f"x-{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 9)}]" for n in range(1, 30)]
    project.write("p.yml", "\n".join(levels) + "\n" + rules("deny: &d [GPL-3.0]\nreview: [MIT]"))
    project.license("GPL-3.0-only")
    assert project.scan("p.yml") == (2, "violation")


def test_repeated_key_below_an_anchor_is_rejected(project, capsys):
    project.license("GPL-3.0-only")
    base = "  _base: &base\n    deny: [GPL-3.0]\n    deny: [SSPL-1.0]\n"
    project.write("p.yml", f"{HEAD}contexts:\n{base}  production:\n    <<: *base\n")
    assert project.scan("p.yml", "--context", "production") == (1, None)
    assert "'deny' is repeated on line 6" in output(capsys)


# --- Policy folder ---------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root can write to read-only files")
@pytest.mark.parametrize("whole_folder", [False, True])
def test_read_only_policy_folder_uses_the_bundled_copy(project, monkeypatch, whole_folder):
    import hashlib

    folder = PolicyManager(LCCConfig()).policy_dir
    old = folder / "permissive.yaml"
    old.write_text(rules("allow: ['*']"))
    monkeypatch.setattr("lcc.policy.base._SUPERSEDED_TEMPLATES", {hashlib.sha256(old.read_bytes()).hexdigest()})
    if whole_folder:
        old.unlink()
    old.exists() and old.chmod(0o444)
    folder.chmod(0o555)
    try:
        project.license("SSPL-1.0")
        assert project.scan("permissive", "--context", "saas") == (2, "violation")
    finally:
        folder.chmod(0o755)


def test_policy_that_exists_twice_is_an_error(project, capsys):
    folder = PolicyManager(LCCConfig()).policy_dir
    (folder / "co.yml").write_text(rules("allow: ['*']"))
    (folder / "co.yaml").write_text(rules("deny: [SSPL-1.0]"))
    project.license("SSPL-1.0")
    assert project.scan("co") == (1, None)
    text = output(capsys).replace(" ", "")
    assert "co.yml" in text and "co.yaml" in text


def test_bundled_policy_is_not_copied_next_to_your_own(project):
    folder = PolicyManager(LCCConfig()).policy_dir
    (folder / "ai-ml-strict.yml").unlink()
    (folder / "ai-ml-strict.yaml").write_text(rules("deny: [MIT]"))
    project.license("MIT")
    assert project.scan("ai-ml-strict") == (2, "violation")


@pytest.mark.parametrize("version", ["current", "2.0.3"])
def test_own_policy_wins_over_the_unedited_bundled_copy(project, monkeypatch, version):
    import hashlib

    folder = PolicyManager(LCCConfig()).policy_dir
    bundled = folder / "permissive.yaml"
    if version == "2.0.3":
        bundled.write_text(rules("allow: ['*']"))
        monkeypatch.setattr("lcc.policy.base._SUPERSEDED_TEMPLATES", {hashlib.sha256(bundled.read_bytes()).hexdigest()})
    (folder / "permissive.yml").write_text(rules("deny: [MIT]"))
    project.license("MIT")
    assert project.scan("permissive") == (2, "violation")
    # An edited copy can be the one that the user means, so LCC does not choose.
    bundled.write_text(bundled.read_text() + "\n# edited\n")
    assert project.scan("permissive") == (1, None)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root can write to read-only folders")
def test_read_only_policy_folder_gives_a_clear_error(project, capsys):
    folder = PolicyManager(LCCConfig()).policy_dir
    source = str(project.write("in.yml", rules("deny: [MIT]")))
    folder.chmod(0o555)
    try:
        for command in (["import", source], ["create", "--name", "mine"], ["delete", "permissive", "--yes"]):
            capsys.readouterr()
            assert main([*project.no_settings(), "policy", *command]) == 1, command
            assert "Permission denied" in output(capsys), command
    finally:
        folder.chmod(0o755)


# --- A name is not a path --------------------------------------------------


@pytest.mark.parametrize("folder", [False, True])
def test_file_or_folder_does_not_replace_a_named_policy(project, capsys, folder):
    project.license("SSPL-1.0")
    if folder:
        (project.root / "permissive").mkdir()
    else:
        project.write("permissive", json.dumps(yaml.safe_load(rules("allow: ['*']"))))
    assert project.scan("permissive") == (2, "violation")
    report = project.write("r.json", '{"findings": [{"component": {"name": "a"}, "resolved_license": "SSPL-1.0"}]}')
    assert main(["policy", "test", "permissive", str(report)]) == 2
    assert main(["policy", "validate", "permissive"]) == 0


def test_path_to_a_folder_is_an_error(project):
    (project.root / "p.yml").mkdir()
    assert project.scan("p.yml") == (1, None)


@pytest.mark.parametrize("supplied", ["p.yml", "./p.yml"])
def test_policy_file_can_still_be_given_as_a_path(project, supplied):
    project.license("SSPL-1.0")
    project.write("p.yml", rules("deny: [SSPL-1.0]"))
    assert project.scan(supplied) == (2, "violation")


# --- Odd expressions -------------------------------------------------------


def test_deep_nesting_does_not_stop_the_scan(project):
    project.write("p.yml", rules("allow: [MIT]\ndeny: [SSPL-1.0]"))
    project.license("(" * 400 + "MIT" + ")" * 400)
    assert project.scan("p.yml") == (2, "warning")
    project.license("(" * 400 + "SSPL-1.0" + ")" * 400)
    assert project.scan("p.yml") == (2, "violation")


def test_long_expression_is_judged_quickly():
    policy = {"contexts": {"c": {"allow": ["Name-*"]}}}
    start = time.perf_counter()
    assert evaluate_policy(policy, [" AND ".join(f"Name-{n}" for n in range(20_000))]).status == "pass"
    assert time.perf_counter() - start < 5


# --- Model and dataset cards -----------------------------------------------


def card(project: Project, kind: str, tag: str) -> None:
    extra = "pipeline_tag: text-generation\nlibrary_name: transformers\n" if kind == "model" else "task_categories:\n- text-classification\n"
    project.write("README.md", f"---\nlicense: {tag}\n{extra}---\n# Demo\n\nA demo.\n")
    if kind == "model":
        project.write("config.json", '{"model_type": "llama", "architectures": ["LlamaForCausalLM"]}')
        project.write("model.safetensors", "")
    else:
        project.write("dataset_infos.json", "{}")
        project.write("data/train.csv", "a,b\n1,2\n")


@pytest.mark.parametrize(
    "tag",
    ["openrail", "openrail-m", "bigscience-openrail-m", "bigcode-openrail-m", "bigscience-bloom-rail-1.0", "ai-rail-d"],
)
def test_strict_policy_denies_every_rail_license(project, tag):
    card(project, "model", tag)
    assert project.scan("ai-ml-strict", "--context", "production") == (2, "violation")


@pytest.mark.parametrize("kind", ["model", "dataset"])
@pytest.mark.parametrize("tag", ["mit", "apache-2.0", "cc0-1.0", "cc-by-4.0"])
def test_card_with_an_allowed_license_passes(project, kind, tag):
    card(project, kind, tag)
    assert project.scan("ai-ml-strict", "--context", "production") == (0, "pass")


@pytest.mark.parametrize("name", ["LICENSE", "COPYING"])
def test_license_file_that_cannot_be_identified_holds_the_result(project, name):
    card(project, "model", "mit")
    project.write(name, "All rights reserved. Ask us first.\n")
    _, status = project.scan("ai-ml-strict", "--context", "production")
    assert status == "warning"


# --- READMEs ---------------------------------------------------------------

MIT_TEXT = """MIT License

Copyright (c) 2024 The Authors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
"""
UNCLEAR_README = {
    "research license": "# X\n\n## License\n\nThis software is under the Acme Research License. Non-commercial use only.\n",
    "name only": "# X\n\n## License\n\nThis software is under the Acme Research License. See LICENSE.\n",
    "non-commercial": "# X\n\nMIT License. The weights are for non-commercial use.\n",
    "research only": "# X\n\nFor research use only.\n",
    "not for production": "# X\n\nThis is not for production.\n",
    "at the end": "# X\n\n" + "Some text.\n" * 1000 + "\nLicense\n=======\n\nAsk the Acme legal team.\n",
    "html": "<h1>X</h1>\n<h2>License</h2>\n<p>Acme terms apply.</p>\n",
    "line": "# X\n\n**License:** Acme Internal\n",
    "card": "---\nlicense: other\n---\n# X\n",
    "card list": "---\nlicense: [mit, other]\n---\n# X\n",
}
CLEAR_README = {
    "nothing": "# X\n\nA demo.\n",
    "see file": "# X\n\n## License\n\nSee LICENSE\n",
    "see link": "# X\n\n## License\n\nSee [the license](LICENSE.md) for details.\n",
    "copying": "# X\n\n## License\n\nLicensed under the terms in COPYING\n",
    "mit": "# X\n\n## License\n\nThis project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.\n",
    "choice": "# X\n\n## License\n\nLicensed under either of Apache License, Version 2.0 or MIT license at your option.\n",
    "copyleft choice": "# X\n\n## License\n\nDual licensed under the MIT or GPL-2.0 licenses.\n",
    "bsd": "# X\n\n## License\n\nBSD License\n",
    "commercial too": "# X\n\nFree for commercial and non-commercial use.\n\n## License\n\nMIT\n",
    "compatible": "# X\n\n## License\n\nMIT, which is GPL compatible.\n",
    "badge": "# X\n\n[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)\n",
    "link target": "License\n-------\n\nUnder the `MIT License`_.\n\n.. _MIT License: https://example.com/LICENSE\n",
    "other heading": "# X\n\n## License scanning\n\nFinds the Acme License.\n",
    "card": "---\nlicense: mit\n---\n# X\n",
}


@pytest.mark.parametrize("case", UNCLEAR_README)
@pytest.mark.parametrize("name", ["README.md", "sub/README.md"])
def test_readme_with_terms_that_lcc_cannot_read_is_a_warning(project, case, name):
    project.write("LICENSE", MIT_TEXT)
    project.write(name, UNCLEAR_README[case])
    assert project.scan("permissive", "--context", "saas") == (0, "warning")


@pytest.mark.parametrize("case", CLEAR_README)
def test_normal_readme_does_not_cause_a_warning(project, case):
    project.write("LICENSE", MIT_TEXT)
    project.write("README.md", CLEAR_README[case])
    assert project.scan("permissive", "--context", "saas") == (0, "pass")


@pytest.mark.parametrize(
    "text",
    [
        "## License\n\nThis project is under the SSPL-1.0.\n",
        "## License\n\nCode: MIT. Server: SSPL-1.0.\n",
        "---\nlicense: sspl-1.0\n---\n",
    ],
)
def test_denied_license_in_a_readme_is_a_violation(project, text):
    project.write("LICENSE", MIT_TEXT)
    project.write("README.md", text)
    assert project.scan("permissive", "--context", "saas") == (2, "violation")


def test_readme_of_an_installed_package_says_nothing_about_the_project(project):
    project.write("LICENSE", MIT_TEXT)
    project.write("node_modules/a/README.md", UNCLEAR_README["research license"])
    assert project.scan("permissive", "--context", "saas") == (0, "pass")


@pytest.mark.parametrize("kind", ["model", "dataset"])
def test_card_with_license_other_next_to_an_mit_file_is_a_warning(project, kind):
    card(project, kind, "other")
    project.write("LICENSE", MIT_TEXT)
    assert project.scan("ai-ml-strict", "--context", "production") == (0, "warning")


def readme_scan(project: Project, text: str, policy: str = "permissive") -> tuple[int, str | None]:
    project.write("LICENSE", MIT_TEXT)
    project.write("README.md", text)
    return project.scan(policy, *(["--context", "saas"] if policy == "permissive" else []))


@pytest.mark.parametrize(
    "text",
    [
        "The client (also called the SDK or library) is MIT. The server is SSPL-1.0.",
        "The library is MIT or Apache-2.0. The server is SSPL-1.0.",
        "The client is either MIT or Apache-2.0, the server is SSPL-1.0.",
        "The client is MIT or SSPL-1.0. The server is SSPL-1.0.",
        "Use the client or the library under MIT, and the server under SSPL-1.0.",
        "Dual licensed under MIT and Apache-2.0.\n\nThe server is SSPL-1.0.",
        "Either MIT or Apache-2.0:\n\n- SSPL-1.0 (server)",
        "The parts are dual licensed:\n\n* MIT for the client\n* SSPL-1.0 for the server",
        "MIT or Apache-2.0 and SSPL-1.0",
        "SSPL-1.0 AND (MIT OR Apache-2.0)",
        "(MIT OR Apache-2.0) AND SSPL-1.0",
        "MIT, SSPL-1.0",
        "Dual licensed: MIT (client) and SSPL-1.0 (server).",
        "Dual licensed under MIT and SSPL-1.0 (server).",
        "Either MIT (client) or SSPL-1.0 (server).",
        "You have the option to use the MIT client. The server is SSPL-1.0.",
    ],
)
def test_unrelated_or_does_not_hide_a_denied_license(project, text):
    assert readme_scan(project, f"# X\n\n## License\n\n{text}\n") == (2, "violation")


def test_or_that_links_two_terms_does_not_hide_a_denied_license(project):
    """The text has the form of the README of facebookresearch/esm."""
    project.write("p.yml", rules("allow: [MIT]\ndeny: [CC-BY-4.0]"))
    text = (
        "# X\n\n## License\n\nThis source code is licensed under the MIT license found in the `LICENSE` file.\n\n"
        "The Atlas (also referred to as the protein atlas or the structure atlas) data is available under a "
        "CC BY 4.0 license for academic and commercial use.\n"
    )
    assert readme_scan(project, text, "p.yml") == (2, "violation")


def test_version_choice_of_the_gpl_is_not_a_license_choice(project):
    project.write("p.yml", rules("allow: [MIT]\ndeny: [GPL-*]"))
    text = (
        "# X\n\n## License\n\nReleased under MIT and the GNU General Public License as published by the Free Software "
        "Foundation, either version 3 of the License, or (at your option) any later version.\n"
    )
    assert readme_scan(project, text, "p.yml") == (2, "violation")


@pytest.mark.parametrize(
    "text",
    [
        "Licensed under either of Apache-2.0 or MIT at your option.",
        "MIT or Apache-2.0",
        "Dual licensed under MIT and GPL-3.0.",
        "Dual-licensed under the MIT license and the GNU General Public License v3.",
        "Licensed under the MIT license or the GPL-3.0.",
        "MIT, Apache-2.0, or GPL-3.0",
        "MIT OR GPL-3.0-only",
        "Dual licensed under MIT and GPL-3.0 (see LICENSE).",
        "MIT or GPL-3.0 (or later)",
        "[MIT](LICENSE-MIT) or [GPL-3.0](LICENSE-GPL)",
        "Licensed under either of\n\n * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or "
        "http://www.apache.org/licenses/LICENSE-2.0)\n * GPL-3.0 ([LICENSE-GPL](LICENSE-GPL))\n\nat your option.",
    ],
)
def test_real_choice_in_a_readme_is_a_choice(project, text):
    """MIT and Apache-2.0 are allowed and the GPL is denied, so only a choice passes."""
    project.write("p.yml", rules("allow: [MIT, Apache-2.0]\ndeny: [GPL-3.0]"))
    assert readme_scan(project, f"# X\n\n## License\n\n{text}\n", "p.yml") == (0, "pass")


@pytest.mark.parametrize("text", ["GPL-3.0\n\nGPL", "[GPL-3.0](LICENSE-GPL)", "GPL-3.0, see [GPL](COPYING)"])
def test_license_named_again_without_its_version_is_read(project, text):
    assert readme_scan(project, f"# X\n\n## License\n\n{text}\n") == (2, "violation")


def test_choice_of_two_allowed_licenses_passes_if_one_is_allowed(project):
    project.write("p.yml", rules("allow: [MIT]\ndeny: [Apache-2.0]"))
    for text in ("Licensed under either of Apache-2.0 or MIT at your option.", "MIT or Apache-2.0"):
        assert readme_scan(project, f"# X\n\n## License\n\n{text}\n", "p.yml") == (0, "pass")


@pytest.mark.parametrize(
    "heading",
    ["## 7. License", "### 9. License", "## 7 License", "## 7.1 License", "## 7.1. License", "## **7. License**", "<h2>7. License</h2>"],
)
def test_numbered_license_heading_is_read(project, heading):
    assert readme_scan(project, f"# X\n\n{heading}\n\nThe server is SSPL-1.0.\n\n## 8. Contact\n\nx\n") == (2, "violation")


@pytest.mark.parametrize("text", ["MIT with the Commons Clause.", "MIT + Commons-Clause", "MIT, with the Common Clause"])
def test_commons_clause_needs_review(project, text):
    assert readme_scan(project, f"# X\n\n## License\n\n{text}\n") == (0, "warning")


# --- Large values ----------------------------------------------------------


def alias_policy(place: str, levels: int = 6) -> str:
    """A policy of about 300 bytes. Written out, the value in ``place`` has nine times more entries per level."""
    lines = ["x-0: &a0 [x, x]", *(f"x-{n}: &a{n} [{','.join([f'*a{n - 1}'] * 9)}]" for n in range(1, levels))]
    return "\n".join(lines) + "\n" + rules(place.replace("BIG", f"*a{levels - 1}"))


PLACES = {
    "deny": "deny: [BIG]",
    "allow": "allow: [BIG]",
    "decision": "allow: [MIT]\noverrides: {a: {decision: BIG}}",
}


@pytest.mark.parametrize("place", PLACES)
def test_error_message_for_a_policy_with_many_aliases_is_short(project, capsys, place):
    project.write("p.yml", alias_policy(PLACES[place]))
    tracemalloc.start()
    try:
        assert main(["policy", "validate", "p.yml"]) == 1
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(capsys.readouterr().out) < 5_000
    assert peak < 3_000_000


def test_default_context_with_many_aliases_gives_a_short_message(project, capsys):
    text = alias_policy("deny: [MIT]").replace("contexts:", "default_context: *a5\ncontexts:")
    project.write("p.yml", text)
    assert main(["policy", "validate", "p.yml"]) == 1
    assert len(capsys.readouterr().out) < 5_000


@pytest.mark.parametrize(
    "place",
    [
        "deny: [MIT]\ndeny_reasons: {MIT: BIG}",
        "deny: [MIT]\nexplanation: [BIG]",
        "deny: [SSPL-1.0]\noverrides: {LICENSE: {decision: violation, reason: BIG, explanation: BIG}}",
    ],
)
def test_decision_text_with_many_aliases_is_short(project, place):
    project.write("LICENSE", MIT_TEXT)
    project.write("p.yml", alias_policy(place))
    assert project.scan("p.yml") == (2, "violation")
    assert (project.root.parent / "report.json").stat().st_size < 20_000


def test_long_names_and_many_mistakes_give_a_short_message(project, capsys):
    """Every context repeats the same mistakes, and every message repeats the name of its context."""
    base = "x-a: &a {deny: [" + ", ".join(f"{n}" for n in range(40)) + "]}\n"
    contexts = "".join(f"  ? {'c' * 2_000}{n}\n  : *a\n" for n in range(40))
    project.write("p.yml", f"{HEAD}{base}contexts:\n{contexts}")
    assert main(["policy", "validate", "p.yml"]) == 1
    text = output(capsys)
    assert len(text) < 60_000
    assert "more problems" in text
