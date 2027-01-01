"""A policy file must do what it says, seen through the CLI and its exit code.

Every test here is a way in which a denied or unknown license once got through
with exit code 0, or a valid policy that must keep working.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import pytest
import yaml

from lcc.cli.main import main
from lcc.config import LCCConfig
from lcc.models import Component, ComponentType
from lcc.policy import PolicyManager, evaluate_policy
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


@pytest.mark.parametrize("key", ["allow", "deny", "review", "denied"])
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
    project.write("p.yml", rules(f"allow: ['*']\n{key}:\n  - {item}".removeprefix("allow: ['*']\n" if key == "allow" else "")))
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


# --- Keys ------------------------------------------------------------------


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


@pytest.mark.parametrize("name", ["UNLICENSED", "LicenseRef-Commercial", "GPL", "Made-Up-1.0", "Some License"])
def test_unknown_name_is_a_warning_when_there_is_only_a_deny_list(project, name):
    project.license(name)
    project.write("p.yml", rules("deny: [SSPL-1.0]"))
    assert project.scan("p.yml") == (0, "warning")


@pytest.mark.parametrize(
    ("text", "denied"),
    [
        ("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", "GPL-3.0"),
        ("Creative Commons Attribution-NonCommercial 4.0 International\n", "CC-BY-NC-4.0"),
        ("SPDX-License-Identifier: SSPL\n", "SSPL-1.0"),
    ],
)
def test_name_without_a_version_is_a_warning_when_a_version_is_denied(project, text, denied):
    project.write("LICENSE", text)
    project.write("p.yml", rules(f"allow: ['*']\ndeny: [{denied}]"))
    assert project.scan("p.yml") == (0, "warning")


@pytest.mark.parametrize("name", ["MIT", "Zlib", "GPLv2", "GPL-2.0+", "LicenseRef-llama-3.1", "MIT AND Zlib"])
def test_known_name_still_passes_when_there_is_only_a_deny_list(project, name):
    project.license(name)
    project.write("p.yml", rules("deny: [SSPL-1.0]"))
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
    assert project.scan("p.yml") == (0, "warning")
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
