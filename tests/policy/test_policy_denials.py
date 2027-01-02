"""A denied license must be a violation however it is spelled or combined."""

from __future__ import annotations

from importlib import resources

import pytest
import yaml

from lcc.config import LCCConfig
from lcc.models import Component, ComponentType
from lcc.policy import PolicyError, PolicyManager, evaluate_policy
from lcc.policy.expression import ExpressionError, parse_expression
from lcc.resolution.ai_model import AIModelLicenseResolver

BUNDLED = {
    item.name: yaml.safe_load(item.read_text(encoding="utf-8"))
    for item in resources.files("lcc.data.policies").iterdir()
    if item.name.endswith((".yml", ".yaml"))
}
DENIALS = [
    (name, context, pattern.replace("*", "3.0"))
    for name, policy in BUNDLED.items()
    for context, rules in policy["contexts"].items()
    for pattern in rules.get("deny") or []
]


def policy(**rules) -> dict:
    return {"name": "t", "disclaimer": "d", "contexts": {"default": rules}}


def status(expression: str | list[str], **rules) -> str:
    licenses = [expression] if isinstance(expression, str) else expression
    return evaluate_policy(policy(**rules), licenses).status


def resolved_from_card(tag: str) -> str:
    component = Component(name="m", version="1", type=ComponentType.AI_MODEL, metadata={"license_from_card": tag})
    return next(iter(AIModelLicenseResolver().resolve(component))).license_expression


@pytest.fixture
def manager(tmp_path, monkeypatch) -> PolicyManager:
    monkeypatch.setenv("LCC_POLICY_DIR", str(tmp_path / "policies"))
    monkeypatch.setenv("HOME", str(tmp_path))
    return PolicyManager(LCCConfig())


# --- Bundled policies ------------------------------------------------------


def test_bundled_policies_use_known_keys(manager):
    for name, data in BUNDLED.items():
        assert manager.validate_policy(data) == [], name
        for rules in data["contexts"].values():
            assert not {"allowed", "denied"} & rules.keys(), name


@pytest.mark.parametrize(("name", "context", "license_id"), DENIALS)
def test_every_bundled_denial_is_a_violation(name, context, license_id):
    spellings = {license_id, license_id.upper(), f"LicenseRef-{license_id}", resolved_from_card(license_id)}
    for spelling in spellings:
        assert evaluate_policy(BUNDLED[name], [spelling], context=context).status == "violation", spelling


@pytest.mark.parametrize(
    "tag",
    [
        "llama2", "llama3", "llama3.1", "llama3.2", "llama3.3", "llama4", "gemma", "openrail", "openrail++",
        "creativeml-openrail-m", "bigscience-bloom-rail-1.0", "cc-by-nc-2.0", "cc-by-nc-4.0",
        "cc-by-nc-sa-3.0", "cc-by-nc-nd-4.0", "cc-by-nd-4.0", "cc-by-sa-4.0", "odbl", "cdla-sharing-1.0",
        "gpl", "gpl-3.0", "agpl-3.0", "lgpl-3.0", "lgpl", "mpl-2.0",
    ],
)
def test_strict_policy_denies_restricted_hub_tags(tag):
    decision = evaluate_policy(BUNDLED["ai-ml-strict.yml"], [resolved_from_card(tag)], context="production")
    assert decision.status == "violation"


@pytest.mark.parametrize("tag", ["mit", "apache-2.0", "bsd-3-clause", "isc", "cc0-1.0", "cc-by-4.0", "odc-by"])
def test_strict_policy_still_allows_permissive_hub_tags(tag):
    decision = evaluate_policy(BUNDLED["ai-ml-strict.yml"], [resolved_from_card(tag)], context="production")
    assert decision.status == "pass"


# --- Names -----------------------------------------------------------------


def test_gnu_names():
    assert status("GPL-3.0-only", allow=["MIT"], deny=["GPL-3.0"]) == "violation"
    assert status("GPL-3.0", allow=["MIT"], deny=["GPL-3.0-only"]) == "violation"
    assert status("GPL-3.0+", allow=["MIT"], deny=["GPL-3.0-or-later"]) == "violation"
    # A different grant, so it is not denied by this rule. It is not allowed either.
    assert status("GPL-3.0-or-later", allow=["MIT"], deny=["GPL-3.0-only"]) == "warning"
    assert status("LGPL-3.0-only", allow=["LGPL-3.0"], deny=["GPL-3.0"]) == "pass"


def test_denying_a_gnu_license_covers_or_later():
    assert status("AGPL-3.0-or-later", allow=["MIT"], deny=["AGPL-3.0"]) == "violation"
    assert status("AGPL-3.0+", allow=["*"], deny=["AGPL-3.0"]) == "violation"
    # The author can still allow it by name, and an allow entry is never widened.
    assert status("GPL-2.0-or-later", allow=["GPL-2.0-or-later"], deny=["GPL-2.0"]) == "pass"
    assert status("GPL-2.0-or-later", allow=["GPL-2.0"]) == "warning"


def test_family_without_a_version_can_be_denied_but_not_allowed():
    assert status("AGPL", allow=["MIT"], deny=["AGPL-*"]) == "violation"
    assert status("BSD", allow=["BSD-*"]) == "warning"


@pytest.mark.parametrize("name", ["UNKNOWN", "NOASSERTION", "NONE", ""])
@pytest.mark.parametrize("rules", [{"deny": ["SSPL-1.0"]}, {"allow": ["*"]}, {"allow": ["MIT"]}])
def test_unresolved_license_never_passes(name, rules):
    assert status(name, **rules) == "warning"


# --- Expressions -----------------------------------------------------------

RULES = {"allow": ["MIT", "Apache-2.0", "BSD-*"], "deny": ["SSPL-1.0", "GPL-*"]}


@pytest.mark.parametrize(
    ("expression", "expected", "chosen"),
    [
        ("MIT AND SSPL-1.0", "violation", "MIT AND SSPL-1.0"),
        ("SSPL-1.0 AND MIT", "violation", "SSPL-1.0 AND MIT"),
        ("(MIT OR Apache-2.0) AND SSPL-1.0", "violation", "MIT AND SSPL-1.0"),
        ("BSD-3-Clause AND SSPL-1.0", "violation", "BSD-3-Clause AND SSPL-1.0"),
        ("MIT AND Apache-2.0", "pass", "MIT AND Apache-2.0"),
        ("MIT AND Zlib", "warning", "MIT AND Zlib"),
        ("MIT OR SSPL-1.0", "pass", "MIT"),
        ("SSPL-1.0 or MIT", "pass", "MIT"),
        ("SSPL-1.0 OR GPL-3.0-only", "violation", None),
        ("Zlib OR SSPL-1.0", "warning", "Zlib"),
        # AND binds tighter than OR
        ("MIT OR Apache-2.0 AND SSPL-1.0", "pass", "MIT"),
        ("SSPL-1.0 OR (MIT AND (Apache-2.0 OR GPL-2.0-only))", "pass", "MIT AND Apache-2.0"),
        ("Apache-2.0 WITH LLVM-exception", "pass", "Apache-2.0 WITH LLVM-exception"),
        ("MIT WITH Made-Up-exception", "warning", None),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "violation", None),
    ],
)
def test_expressions(expression, expected, chosen):
    decision = evaluate_policy(policy(**RULES), [expression])
    assert decision.status == expected
    if chosen:
        assert decision.chosen_license == chosen


def test_chosen_branch_is_recorded():
    decision = evaluate_policy(policy(**RULES), ["MIT OR SSPL-1.0"])
    assert "Chose MIT from 'MIT OR SSPL-1.0'." in decision.reasons
    assert {item.license: item.disposition for item in decision.alternatives} == {"MIT": "allow", "SSPL-1.0": "deny"}


def test_dual_license_mode_all_requires_every_branch():
    assert status("MIT OR SSPL-1.0", **RULES, dual_license_mode="all") == "violation"
    assert status("MIT OR Apache-2.0", **RULES, dual_license_mode="all") == "pass"


def test_conflicting_evidence_is_not_a_choice():
    assert status(["MIT", "SSPL-1.0"], **RULES) == "violation"
    assert status(["MIT", "Zlib"], **RULES) == "warning"


def test_a_rule_can_name_a_license_with_its_exception():
    rules = {"allow": ["MIT", "GPL-2.0-only WITH Classpath-exception-2.0"], "deny": ["GPL-*"]}
    assert status("GPL-2.0-only WITH Classpath-exception-2.0", **rules) == "pass"
    assert status("GPL-2.0-only", **rules) == "violation"
    assert status("GPL-2.0-only WITH GCC-exception-2.0", **rules) == "violation"


@pytest.mark.parametrize("text", ["MIT AND", "(MIT", "MIT)", "MIT Apache-2.0", "AND MIT", "MIT WITH", "", "MIT/GPL-3.0"])
def test_invalid_expressions_are_rejected(text):
    with pytest.raises(ExpressionError):
        parse_expression(text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("MIT AND", "warning"),
        ("MIT/GPL-3.0", "violation"),
        ("MIT, SSPL-1.0", "violation"),
        ("MIT License", "pass"),
        ("MIT License and more", "warning"),
        ("BSD-3-Clause, something else", "warning"),
    ],
)
def test_text_that_is_not_an_expression_never_passes_by_accident(text, expected):
    assert status(text, **RULES) == expected


def test_free_text_can_be_allowed_on_purpose():
    assert status("MIT License", allow=["MIT License"]) == "pass"
    assert status("Apache License 2.0", allow=["Apache*"]) == "pass"


# --- Policy files ----------------------------------------------------------

LEGACY = "name: mine\ndisclaimer: d\ncontexts:\n  production:\n    allowed: [MIT]\n    denied: [SSPL-1.0]\n"


def test_older_key_names_are_enforced(manager, tmp_path):
    source = tmp_path / "mine.yml"
    source.write_text(LEGACY)
    manager.import_policy(source)
    for data in (manager.load_policy("mine").data, manager.load_policy_file(source), yaml.safe_load(LEGACY)):
        assert evaluate_policy(data, ["SSPL-1.0"]).status == "violation"
        assert evaluate_policy(data, ["MIT"]).status == "pass"


def test_old_and_new_key_names_are_merged():
    assert status("SSPL-1.0", deny=["GPL-3.0"], denied=["SSPL-1.0"]) == "violation"
    assert status("GPL-3.0", deny=["GPL-3.0"], denied=["SSPL-1.0"]) == "violation"


@pytest.mark.parametrize("key", ["denies", "Deny", "blocked"])
def test_unknown_keys_are_rejected(manager, tmp_path, key):
    source = tmp_path / "bad.yml"
    source.write_text(f"name: bad\ndisclaimer: d\ncontexts:\n  production:\n    {key}: [SSPL-1.0]\n")
    with pytest.raises(PolicyError, match=key):
        manager.load_policy_file(source)


def test_rules_outside_a_context_are_rejected(manager):
    data = {**policy(allow=["MIT"]), "deny": ["SSPL-1.0"]}
    assert any("top level" in error for error in manager.validate_policy(data))


def test_private_keys_are_accepted(manager):
    assert manager.validate_policy(policy(allow=["MIT"], **{"x-owner": "legal"})) == []


def test_unreadable_policy_is_a_policy_error(manager, tmp_path):
    source = tmp_path / "broken.yml"
    source.write_text("name: [unclosed")
    with pytest.raises(PolicyError, match="could not be read"):
        manager.load_policy_file(source)


def test_unknown_context_is_an_error():
    with pytest.raises(PolicyError, match="sass.*Available contexts: internal, saas"):
        evaluate_policy({"contexts": {"internal": {}, "saas": {}}}, ["MIT"], context="sass")


def test_active_policy_cannot_be_deleted(manager):
    manager.set_active_policy("permissive")
    with pytest.raises(PolicyError, match="active policy"):
        manager.delete_policy("permissive")
    assert "permissive" in manager.list_policies()


def test_untouched_old_copies_are_replaced_and_edited_ones_are_kept(manager, monkeypatch):
    import hashlib

    old, edited = manager.policy_dir / "ai-ml-strict.yml", manager.policy_dir / "ai-ml-research.yml"
    old.write_text(LEGACY)
    edited.write_text(LEGACY + "# edited\n")
    monkeypatch.setattr("lcc.policy.base._SUPERSEDED_TEMPLATES", {hashlib.sha256(LEGACY.encode()).hexdigest()})
    PolicyManager(LCCConfig())
    assert "llama-*" in old.read_text()
    assert edited.read_text().endswith("# edited\n")
