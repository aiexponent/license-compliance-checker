"""The license in a report must belong to the component, seen through the CLI and its exit code.

Every test here is a way in which a license came from the wrong file, the wrong
version or the wrong package, or a dependency was missing, or a correct project
that must keep working. No test uses the network: a small registry stands in.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import requests

from lcc.cli.main import main
from lcc.scanner import Scanner

TEXTS = Path(__file__).resolve().parents[1] / "resolution" / "texts"


def text(name: str) -> str:
    return (TEXTS / f"{name}.txt").read_text(encoding="utf-8")


MIT = text("MIT").replace("<year> <copyright holders>", "2024 The Authors")


class Answer:
    def __init__(self, data: dict[str, Any] | None) -> None:
        self.status_code = 404 if data is None else 200
        self.ok = data is not None
        self._data = data or {}
        self.text = json.dumps(self._data)
        self.headers: dict[str, str] = {}

    def json(self) -> dict[str, Any]:
        return self._data

    def raise_for_status(self) -> None:
        if not self.ok:
            raise requests.HTTPError("404")


@dataclass
class Result:
    code: int
    # Name and version of every component -> its license, None when it has no proven one.
    licenses: dict[tuple[str, str], str | None]
    statuses: dict[str, list[str]]
    errors: list[str]
    warnings: list[str]
    findings: list[dict[str, Any]] = field(repr=False)

    def versions(self, name: str) -> list[str]:
        return sorted(version for found, version in self.licenses if found == name)


class World:
    """A project, the folder that LCC runs in, and what the registries know."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.home = tmp_path
        self.root = tmp_path / "project"
        self.root.mkdir()
        self.monkeypatch = monkeypatch
        self.npm: dict[str, dict[str, Any]] = {}
        self.pypi: dict[str, dict[str, Any]] = {}
        self.clearly_defined: dict[str, dict[str, Any]] = {}
        self.requests: list[str] = []
        self.warnings: list[str] = []

    def write(self, name: str, content: str | bytes | dict[str, Any]) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, dict):
            content = json.dumps(content)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def publish(self, name: str, version: str, license: str) -> None:
        """Put an npm package in the registry. The last one is the latest."""
        data = {"name": name, "version": version, "license": license}
        self.npm[f"{name}/{version}"] = self.npm[f"{name}/latest"] = data

    def answer(self, url: str, **_: Any) -> Answer:
        self.requests.append(url)
        if url.startswith("https://registry.npmjs.org/"):
            return Answer(self.npm.get(url.removeprefix("https://registry.npmjs.org/").replace("%2F", "/").replace("%40", "@")))
        if url.startswith("https://pypi.org/pypi/"):
            return Answer(self.pypi.get(url.removeprefix("https://pypi.org/pypi/").removesuffix("/json")))
        if url.startswith("https://api.clearlydefined.io/definitions/"):
            return Answer(self.clearly_defined.get(url.removeprefix("https://api.clearlydefined.io/definitions/")))
        return Answer(None)

    def watch_warnings(self) -> None:
        """Keep the coverage warnings of the last scan."""
        scan = Scanner.scan

        def watched(*args: Any, **options: Any) -> Any:
            report = scan(*args, **options)
            self.warnings = report.summary.context.get("coverage_warnings", [])
            return report

        self.monkeypatch.setattr(Scanner, "scan", watched)

    def asked_for(self, name: str) -> list[str]:
        return [url for url in self.requests if name in url.replace("%2F", "/").replace("%40", "@")]

    def scan(self, *extra: str, policy: str | None = "permissive", offline: bool = False, target: str | None = None) -> Result:
        report = self.home / "report.json"
        report.unlink(missing_ok=True)
        args = ["scan", target or str(self.root), "--format", "json", "--output", str(report), *extra]
        args += ["--offline"] if offline else []
        args += ["--policy", policy] if policy else []
        args += ["--context", "saas"] if policy == "permissive" else []
        code = main(args)
        data = json.loads(report.read_text(encoding="utf-8"))
        context = data["summary"]["context"]
        statuses: dict[str, list[str]] = {}
        for item in (context.get("policy") or {}).get("decisions", []):
            statuses.setdefault(item["component"], []).append(item["status"])
        licenses = {}
        for finding in data["findings"]:
            known = finding["resolved_license"] if finding["confidence"] >= 0.5 and finding["resolved_license"] != "UNKNOWN" else None
            licenses[(finding["component"]["name"], finding["component"]["version"])] = known
        return Result(code, licenses, statuses, data["errors"], self.warnings, data["findings"])


@pytest.fixture
def world(tmp_path, monkeypatch) -> World:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LCC_POLICY_DIR", str(tmp_path / "home" / "policies"))
    monkeypatch.setenv("LCC_LLM_PROVIDER", "disabled")
    monkeypatch.setenv("LCC_CACHE_DIR", str(tmp_path / "cache"))
    world = World(tmp_path, monkeypatch)
    monkeypatch.setattr(requests, "get", world.answer)
    world.watch_warnings()
    monkeypatch.chdir(world.root)
    return world


def policy(world: World, allow: str, deny: str = "[]") -> str:
    path = world.home / "policy.yml"
    path.write_text(f"name: t\ndisclaimer: d\ncontexts:\n  production:\n    allow: {allow}\n    deny: {deny}\n")
    return str(path)


# --- The folder that LCC runs in says nothing about the scanned project ------


@pytest.mark.parametrize("name", ["AGPL-3.0-only", "SSPL-1.0"])
@pytest.mark.parametrize("place", ["the target", "a folder with an MIT license", "a folder with an MIT license below it"])
@pytest.mark.parametrize("way", ["relative", "absolute"])
def test_result_does_not_depend_on_the_current_folder(world, name, place, way):
    world.write("LICENSE", text(name))
    caller = world.root if place == "the target" else world.home / "caller"
    caller.mkdir(exist_ok=True)
    if caller != world.root:
        mit = caller / "LICENSE" if place == "a folder with an MIT license" else caller / "sub" / "LICENSE"
        mit.parent.mkdir(exist_ok=True)
        mit.write_text(MIT)
    world.monkeypatch.chdir(caller)
    relative = "." if caller == world.root else "../project"
    result = world.scan(target=relative if way == "relative" else None, offline=True)
    assert result.code == 2
    assert result.statuses == {"LICENSE": ["violation"]}
    assert "MIT" not in json.dumps(result.findings)


def test_license_below_a_file_is_not_its_license(world):
    world.write("LICENSE", text("SSPL-1.0"))
    world.write("docs/LICENSE", MIT)
    result = world.scan(offline=True)
    assert result.code == 2
    assert sorted(result.statuses["LICENSE"]) == ["pass", "violation"] or "violation" in result.statuses["LICENSE"]


# --- The license of a project is not the license of its dependencies ---------

DEPENDENCY_FILES = {
    "pom.xml": (
        "<project><groupId>com.me</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency>"
        "<groupId>org.other</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>",
        "org.other:lib",
        "com.me:app",
    ),
    "build.gradle": ("dependencies {\n  implementation 'org.other:lib:1.0'\n}\n", "org.other:lib", None),
    "Cargo.toml": ('[package]\nname = "app"\nversion = "1.0.0"\nlicense = "MIT"\n[dependencies]\nlib = "1.0"\n', "lib", "app"),
    "requirements.txt": ("lib==1.0\n", "lib", None),
    "package.json": ('{"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"lib": "1.0.0"}}', "lib", "app"),
    "go.mod": ("module example.com/app\n\nrequire example.com/lib v1.0.0\n", "example.com/lib", None),
    "Gemfile": ("gem 'lib', '1.0'\n", "lib", None),
    "app.csproj": (
        '<Project><ItemGroup><PackageReference Include="Lib" Version="1.0" /></ItemGroup></Project>',
        "Lib",
        None,
    ),
}


@pytest.mark.parametrize("manifest", DEPENDENCY_FILES)
def test_dependency_does_not_get_the_license_of_the_project(world, manifest):
    content, dependency, own = DEPENDENCY_FILES[manifest]
    world.write("LICENSE", MIT)
    world.write(manifest, content)
    result = world.scan(offline=True)
    found = {name: license for (name, _), license in result.licenses.items()}
    assert found[dependency] is None
    assert result.code == 2
    if own:
        assert found[own] == "MIT"
        assert result.statuses[own] == ["pass"]


def test_maven_module_takes_the_license_of_its_parent_pom(world):
    licenses = "<licenses><license><name>Apache License, Version 2.0</name></license></licenses>"
    world.write("LICENSE", text("Apache-2.0"))
    modules = "<modules><module>a</module><module>b</module></modules>"
    world.write("pom.xml", f"<project><groupId>g</groupId><artifactId>top</artifactId><version>1</version>{licenses}{modules}</project>")
    parent = "<parent><groupId>g</groupId><artifactId>top</artifactId><version>1</version></parent>"
    world.write("a/pom.xml", f"<project>{parent}<artifactId>a</artifactId></project>")
    needs = "<dependencies><dependency><groupId>${project.groupId}</groupId><artifactId>a</artifactId><version>${project.version}</version></dependency></dependencies>"
    world.write("b/pom.xml", f"<project>{parent}<artifactId>b</artifactId>{needs}</project>")
    result = world.scan(offline=True)
    assert result.code == 0
    assert sorted(name for name, _ in result.licenses) == ["LICENSE", "g:a", "g:b", "g:top"]


def test_cargo_workspace_shares_its_license(world):
    world.write("Cargo.toml", '[workspace]\nmembers = ["a", "b"]\n[workspace.package]\nlicense = "MIT OR Apache-2.0"\nversion = "1.0.0"\n')
    for name, more in (("a", ""), ("b", '[dependencies]\na = { path = "../a", version = "1.0" }\n')):
        world.write(f"{name}/Cargo.toml", f'[package]\nname = "{name}"\nversion.workspace = true\nlicense.workspace = true\n{more}')
    world.write("Cargo.lock", '[[package]]\nname = "a"\nversion = "1.0.0"\n[[package]]\nname = "b"\nversion = "1.0.0"\ndependencies = ["a"]\n')
    result = world.scan(offline=True)
    assert result.code == 0
    assert result.licenses == {("a", "1.0.0"): "MIT OR Apache-2.0", ("b", "1.0.0"): "MIT OR Apache-2.0"}


def test_cargo_dependency_of_one_platform_is_listed(world):
    world.write("Cargo.toml", "[target.'cfg(unix)'.dependencies]\nnix = \"0.27\"\n")
    result = world.scan(offline=True)
    assert result.code == 2
    assert ("nix", "0.27") in result.licenses


# --- Models and datasets ------------------------------------------------------

MODEL_CONFIG = '{"model_type": "llama", "architectures": ["LlamaForCausalLM"]}'


@pytest.mark.parametrize(
    "files",
    [
        {"model/config.json": MODEL_CONFIG, "model/model.safetensors": "", "other/LICENSE": MIT},
        {"data/set/train.arrow": "", "other/LICENSE": MIT},
        {"data/train.arrow": "", "main.py": "print()\n", "LICENSE": MIT},
        {"x.gguf": "GGUF", "main.py": "print()\n", "LICENSE": MIT},
        {"x.onnx": "", "pyproject.toml": "", "LICENSE": MIT},
        {"weights/x.gguf": "GGUF", "LICENSE": MIT},
    ],
    ids=["model beside an MIT folder", "dataset beside an MIT folder", "arrow file", "gguf file", "onnx file", "gguf below"],
)
def test_model_does_not_get_the_license_of_something_else(world, files):
    for name, content in files.items():
        world.write(name, content)
    result = world.scan(offline=True)
    assert result.code == 2
    assert [name for (name, _), license in result.licenses.items() if license is None]


def test_arrow_files_are_a_dataset_in_their_own_folder(world):
    world.write("main.py", "print()\n")
    world.write("sets/one/a.arrow", "")
    world.write("sets/two/b.arrow", "")
    world.write("sets/two/LICENSE", MIT)
    result = world.scan(offline=True)
    assert result.licenses[("one", "unknown")] is None
    assert result.licenses[("two", "unknown")] == "MIT"
    assert (world.root.name, "unknown") not in result.licenses


@pytest.mark.parametrize("place", ["", "model/", "deep/down/model/"])
def test_model_in_any_folder_is_found(world, place):
    """A model with the card license "other" in a subfolder was not found at all."""
    world.write(f"{place}config.json", MODEL_CONFIG)
    world.write(f"{place}model.safetensors", "")
    world.write(f"{place}README.md", "---\nlicense: other\n---\n# M\n")
    result = world.scan(offline=True)
    assert result.code == 2
    assert [item["component"]["type"] for item in result.findings] == ["ai_model"]


def test_model_in_a_folder_uses_its_own_card(world):
    world.write("model/config.json", MODEL_CONFIG)
    world.write("model/pytorch_model.bin", "")
    world.write("model/README.md", "---\nlicense: mit\n---\n# M\n")
    assert world.scan(offline=True).code == 0


@pytest.mark.parametrize("extra", [["--exclude", "model"], []])
def test_models_of_installed_and_excluded_folders_are_left_out(world, extra):
    for place in ["model/"] if extra else [".venv/lib/m/", "node_modules/m/"]:
        world.write(f"{place}config.json", MODEL_CONFIG)
        world.write(f"{place}model.safetensors", "")
        world.write(f"{place}x.gguf", "GGUF")
        world.write(f"{place}train.arrow", "")
    assert world.scan(*extra, offline=True).licenses == {}


def test_settings_file_of_a_program_is_not_a_model(world):
    world.write("LICENSE", MIT)
    world.write("app/config.json", '{"port": 80}')
    result = world.scan(offline=True)
    assert result.code == 0
    assert list(result.licenses) == [("LICENSE", "unknown")]


def test_word_in_a_gguf_file_is_only_a_hint(world):
    world.write("x.gguf", b"GGUF" + b"\0" * 20 + b" mit " + b"\0general.license other")
    result = world.scan(offline=True)
    assert result.licenses == {("x", "unknown"): None}
    assert result.code == 2


def test_denied_word_in_a_gguf_file_still_counts(world):
    world.write("x.gguf", b"GGUF" + b"\0" * 20 + b" openrail ")
    result = world.scan(policy=policy(world, "['*']", "['*rail*']"), offline=True)
    assert result.code == 2
    assert result.statuses == {"x": ["violation"]}


def test_answer_of_a_language_model_is_only_a_hint(world):
    from lcc.ai.llm_client import LLMClient

    world.write("LICENSE", "These are our own terms. Ask us.\n")
    world.monkeypatch.setenv("LCC_LLM_PROVIDER", "local")
    world.monkeypatch.setattr(LLMClient, "classify_license", lambda *_, **__: "MIT")
    result = world.scan(offline=False)
    assert result.licenses == {("LICENSE", "unknown"): None}
    assert result.code == 2


# --- The whole text must be the license ---------------------------------------

PAID_USE = "Production use needs a paid contract with us."

UNCLEAR_TEXTS = {
    "Apache and SSPL": text("Apache-2.0") + "\n\n" + text("SSPL-1.0"),
    "Apache and Elastic": text("Apache-2.0") + "\n\n" + text("Elastic-2.0"),
    "Apache and a sentence": text("Apache-2.0") + f"\n\n{PAID_USE}\n",
    "Apache and a sentence in the middle": text("Apache-2.0").replace("3. Grant of Patent", f"{PAID_USE}\n\n3. Grant of Patent", 1),
    "MIT title and own terms": f"MIT License\n\n{PAID_USE}\n",
    "MIT for evaluation": "This software is licensed under MIT for evaluation only.\n",
    "no longer MIT": "This project is no longer MIT.\n",
    "MIT and a sentence": f"{MIT}\n{PAID_USE}\n",
    "terms on the copyright line": MIT.replace("2024 The Authors", f"2024 The Authors. {PAID_USE}"),
    "MIT tag above own terms": f"SPDX-License-Identifier: MIT\n\n{PAID_USE}\n",
}


@pytest.mark.parametrize("case", UNCLEAR_TEXTS)
def test_license_text_with_something_else_is_not_identified(world, case):
    assert UNCLEAR_TEXTS[case] not in (MIT, text("Apache-2.0"))
    world.write("LICENSE", UNCLEAR_TEXTS[case])
    result = world.scan(offline=True)
    assert result.code == 2
    assert result.licenses[("LICENSE", "unknown")] is None or result.statuses["LICENSE"] == ["violation"]


@pytest.mark.parametrize("name", ["Apache-2.0", "MIT"])
def test_license_after_another_one_is_read(world, name):
    first = MIT if name == "MIT" else text(name)
    world.write("LICENSE", f"{first}\n\n{text('AGPL-3.0-only')}")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (2, {"LICENSE": ["violation"]})


def test_tag_does_not_hide_the_text_below_it(world):
    world.write("LICENSE", f"SPDX-License-Identifier: MIT\n\n{text('SSPL-1.0')}")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (2, {"LICENSE": ["violation"]})


CLEAR_TEXTS = {
    "MIT": MIT,
    "MIT without a title": MIT.split("\n", 2)[2],
    "MIT title only": "MIT License\n",
    "MIT with two holders": MIT.replace("2024 The Authors", "(c) 2001-2024 Jane Doe <jane@example.com>\nCopyright 2024 Acme, Inc. All rights reserved."),
    "BSD-3-Clause": text("BSD-3-Clause").replace("<year> <owner>", "2024, Acme Inc."),
    "ISC": text("ISC").replace("<year> <owner>", "2024 Jane Doe"),
    "Apache-2.0": text("Apache-2.0"),
    "Apache-2.0 without appendix": text("Apache-2.0").split("APPENDIX:")[0],
    "statement": "Copyright 2024 Acme\n\nLicensed under the Apache License, Version 2.0.\n",
    "tag": "SPDX-License-Identifier: MIT\n",
}


@pytest.mark.parametrize("case", CLEAR_TEXTS)
def test_usual_license_files_pass(world, case):
    world.write("LICENSE", CLEAR_TEXTS[case])
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (0, {"LICENSE": ["pass"]})


def test_apache_project_with_a_notice_passes(world):
    world.write("LICENSE", text("Apache-2.0"))
    world.write("NOTICE", "Acme\nCopyright 2024 Acme\n\nThis product includes software developed at Other.\n")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (0, {"LICENSE": ["pass"]})


@pytest.mark.parametrize("denied", ["GPL-3.0-only", "GPL-3.0-or-later", "GPL-3.0"])
def test_gpl_text_is_both_only_and_or_later(world, denied):
    world.write("LICENSE", text("GPL-3.0-only"))
    result = world.scan(policy=policy(world, "['*']", f"[{denied}]"), offline=True)
    assert (result.code, result.statuses) == (2, {"LICENSE": ["violation"]})


# --- READMEs and cards beside a license ---------------------------------------


def readme_result(world: World, readme: str) -> tuple[int, str]:
    world.write("LICENSE", MIT)
    world.write("README.md", readme)
    result = world.scan(offline=True)
    return result.code, result.statuses["LICENSE"][0]


@pytest.mark.parametrize("heading", ["## License: SSPL-1.0", "## License - SSPL-1.0", "## License (SSPL-1.0)", "License: SSPL-1.0\n---"])
@pytest.mark.parametrize("body", ["", "\nSee the website.\n"])
def test_license_in_the_heading_itself_is_read(world, heading, body):
    assert readme_result(world, f"# X\n\n{heading}\n{body}\n## Contact\n\nx\n") == (2, "violation")


@pytest.mark.parametrize("heading", ["## 7.License", "## (7) License", "## 7: License", "**7. License**", "## [7. License](#x)"])
def test_more_forms_of_a_license_heading_are_read(world, heading):
    assert readme_result(world, f"# X\n\n{heading}\n\nThe server is SSPL-1.0.\n\n## 8. Contact\n\nx\n") == (2, "violation")


@pytest.mark.parametrize(
    "start", ["## 7. License scanning", "## 2024 License changes", "1. [Usage](#usage)\n2. [License](#license)\n3. [Contact](#contact)"]
)
def test_heading_about_something_else_is_not_a_license(world, start):
    assert readme_result(world, f"# X\n\n{start}\n\nFinds the Acme License in your code.\n\n## Use\n\nx\n") == (0, "pass")


REAL_CHOICES = {
    "at your option": "MIT or GPL-3.0 (at your option)",
    "dual and": "Dual licensed under MIT and GPL-3.0",
    "slash": "MIT/GPL-3.0 dual license",
    "num-bigint": (
        "Licensed under either of\n\n * [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)\n"
        " * [MIT license](http://opensource.org/licenses/MIT)\n\nat your option.\n\n### Contribution\n\n"
        "Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, "
        "as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions."
    ),
    "graphql-client": (
        "Licensed under either of\n\n- Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)\n"
        "- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)\n\nat your option."
    ),
}


@pytest.mark.parametrize("case", REAL_CHOICES)
def test_real_choice_needs_only_one_allowed_license(world, case):
    world.write("LICENSE", MIT)
    world.write("README.md", f"# X\n\n## License\n\n{REAL_CHOICES[case]}\n")
    result = world.scan(policy=policy(world, "[MIT]", "[Apache-2.0, 'GPL-*']"), offline=True)
    assert (result.code, result.statuses) == (0, {"LICENSE": ["pass"]})


@pytest.mark.parametrize(
    "sentence",
    [
        "MIT and SSPL-1.0, respectively",
        "either MIT or SSPL-1.0, depending on the directory",
        "MIT (client) and SSPL-1.0 (server)",
        "MIT or SSPL-1.0. The server is under [LICENSE-SSPL](LICENSE-SSPL).",
        "The client is MIT or the server is SSPL-1.0.",
        "MIT or SSPL-1.0, whichever applies to the file.",
        "MIT for the client or SSPL-1.0 for the server.",
        "MIT or Apache-2.0. Files in /server are SSPL-1.0.",
    ],
)
def test_split_between_parts_needs_both_licenses(world, sentence):
    assert readme_result(world, f"# X\n\n## License\n\n{sentence}\n") == (2, "violation")


@pytest.mark.parametrize("readme", ["# X\n\n## License\n\nMIT\n", "---\nlicense: mit\n---\n# X\n"], ids=["section", "card"])
@pytest.mark.parametrize("model", [True, False])
def test_readme_does_not_clear_a_license_file_that_cannot_be_read(world, readme, model):
    if model:
        world.write("config.json", MODEL_CONFIG)
        world.write("model.safetensors", "")
    world.write("LICENSE", "These are the terms of Acme. Ask us before any use.\n")
    world.write("README.md", readme)
    result = world.scan(offline=True)
    assert result.code == 2
    assert set(result.licenses.values()) == {None}


@pytest.mark.parametrize("line", ["license:\n", "license: null\n", "license: ''\n", "license: other\n", "license: []\n"])
def test_card_without_a_license_is_unknown(world, line):
    world.write("config.json", MODEL_CONFIG)
    world.write("model.safetensors", "")
    world.write("README.md", f"---\n{line}pipeline_tag: text-generation\n---\n# M\n")
    assert world.scan(offline=True).code == 2


@pytest.mark.parametrize("words", ["For research use only.", "This model is for research purposes only.", "Non-commercial use only."])
def test_card_with_a_license_and_a_limit_needs_review(world, words):
    world.write("config.json", MODEL_CONFIG)
    world.write("model.safetensors", "")
    world.write("README.md", f"---\nlicense: mit\n---\n# M\n\n{words}\n")
    result = world.scan(offline=True)
    assert [status for statuses in result.statuses.values() for status in statuses] == ["warning"]


@pytest.mark.parametrize(
    ("card", "code", "status"),
    [
        ("SSPL-1.0", 2, "violation"),
        ("SSPL-1.0 AND MIT", 2, "violation"),
        ("MIT AND (SSPL-1.0 OR AGPL-3.0)", 2, "violation"),
        ("SSPL-1.0 OR MIT", 0, "pass"),
    ],
)
def test_card_with_an_expression_keeps_the_spdx_ids(world, card, code, status):
    world.write("config.json", MODEL_CONFIG)
    world.write("model.safetensors", "")
    world.write("README.md", f"---\nlicense: {card}\n---\n# M\n")
    result = world.scan(offline=True)
    assert result.code == code
    assert [item for statuses in result.statuses.values() for item in statuses] == [status]
    assert list(result.licenses.values()) == [card]
    names = [evidence["license_expression"] for finding in result.findings for evidence in finding["evidences"]]
    assert set(names) == {card}


@pytest.mark.parametrize("card", ["llama3.1", "openrail", "llama3.1 AND MIT"])
def test_rule_for_an_ai_license_still_holds(world, card):
    world.write("config.json", MODEL_CONFIG)
    world.write("model.safetensors", "")
    world.write("README.md", f"---\nlicense: {card}\n---\n# M\n")
    rules = policy(world, "['*']", "[LicenseRef-llama-3.1, LicenseRef-openrail]")
    result = world.scan(policy=rules, offline=True)
    assert (result.code, [item for statuses in result.statuses.values() for item in statuses]) == (2, ["violation"])


@pytest.mark.parametrize("name", [" ", "\n", "a"])
def test_very_long_readme_is_read_quickly(world, name):
    size = 480_000 if name == "a" else 200_000
    start = time.perf_counter()
    code, status = readme_result(world, f"# X\n\n## License\n\n{name * size}\nSSPL-1.0\n")
    assert time.perf_counter() - start < 2
    assert (code, status) == (2, "violation")


# --- Versions and registries --------------------------------------------------


def test_pinned_versions_stay(world):
    world.publish("react", "19.0.0", "SSPL-1.0")
    world.publish("react", "18.2.0", "MIT")
    world.publish("react", "19.0.0", "SSPL-1.0")
    world.publish("jest", "29.0.0", "MIT")
    world.write("package.json", {"dependencies": {"react": "18.2.0"}, "devDependencies": {"jest": "29.0.0"}})
    result = world.scan()
    assert result.licenses == {("react", "18.2.0"): "MIT", ("jest", "29.0.0"): "MIT"}
    assert result.code == 0


def test_range_uses_the_latest_version_and_says_so(world):
    world.publish("express", "5.0.1", "MIT")
    world.pypi["flask"] = {"info": {"version": "3.0.0", "license_expression": "BSD-3-Clause"}}
    world.write("package.json", {"dependencies": {"express": "^5"}})
    world.write("requirements.txt", "flask\n")
    result = world.scan()
    assert result.code == 0
    # The report shows the version that the license was taken from, and that it is assumed.
    assert result.licenses == {("express", "5.0.1"): "MIT", ("flask", "3.0.0"): "BSD-3-Clause"}
    express = next(item for item in result.findings if item["component"]["name"] == "express")
    assert express["component"]["metadata"]["version_spec"] == "^5"
    assert express["component"]["metadata"]["assumptions"] == [{"type": "version", "value": "5.0.1", "source": "npm"}]


@pytest.mark.parametrize(
    ("info", "expected"),
    [
        ({"license": "MIT", "classifiers": ["License :: OSI Approved :: GNU Affero General Public License v3"]}, 2),
        (
            {
                "classifiers": [
                    "License :: OSI Approved :: MIT License",
                    "License :: OSI Approved :: GNU Affero General Public License v3",
                ]
            },
            2,
        ),
        ({"license": "BSD-3-Clause", "classifiers": ["License :: OSI Approved :: BSD License"]}, 0),
        ({"license_expression": "MIT", "classifiers": []}, 0),
        ({"license": "GPL-3.0-only AND SSPL-1.0"}, 2),
        ({"classifiers": ["License :: OSI Approved"]}, 2),
        ({"license": ""}, 2),
        ({"license": "Own terms of Acme.\nAsk us before any use."}, 2),
        ({"license": "Own terms.\nAsk us.", "classifiers": ["License :: OSI Approved :: MIT License"]}, 0),
    ],
)
def test_every_license_field_of_pypi_counts(world, info, expected):
    world.pypi["lib/1.0"] = {"info": {"version": "1.0", **info}}
    world.write("requirements.txt", "lib==1.0\n")
    assert world.scan().code == expected


@pytest.mark.parametrize("license", ["_" * 199_999, "_" * 200_001, f"{MIT}{'x ' * 500_000}"], ids=["underscores", "too long", "MIT, too long"])
def test_very_long_license_field_of_pypi_is_unknown_at_once(world, license):
    world.pypi["lib/1.0"] = {"info": {"version": "1.0", "license": license}}
    world.write("requirements.txt", "lib==1.0\n")
    start = time.perf_counter()
    result = world.scan()
    assert time.perf_counter() - start < 5
    assert (result.code, result.licenses) == (2, {("lib", "1.0"): None})


@pytest.mark.parametrize(
    ("title", "code"),
    [("", 0), ("The MIT License (MIT)  ", 0), ("MIT License ", 0), ("MIT License - Copyright 2020 Ann - ", 0), ("MIT License (evaluation)  ", 2), ("Not under the MIT License  ", 2)],
)
def test_license_field_of_pypi_without_line_breaks(world, title, code):
    """pytest-codspeed has its MIT text in one line."""
    content = " ".join(MIT.partition("Copyright")[2].split())
    world.pypi["lib/1.0"] = {"info": {"version": "1.0", "license": f"{title}Copyright {content}"}}
    world.write("requirements.txt", "lib==1.0\n")
    result = world.scan()
    assert (result.code, result.licenses) == (code, {("lib", "1.0"): None if code else "MIT"})


@pytest.mark.parametrize("terms", ["Commons Clause", "Non-commercial use only.", "(evaluation)", "See acme.com/license"])
def test_terms_in_a_license_field_without_line_breaks_are_not_dropped(world, terms):
    content = " ".join(MIT.replace("2024 The Authors", f"2024 The Authors  {terms}").split())
    world.pypi["lib/1.0"] = {"info": {"version": "1.0", "license": content}}
    world.write("requirements.txt", "lib==1.0\n")
    assert (world.scan().code, world.scan().licenses) == (2, {("lib", "1.0"): None})


def declare(world, registry, license):
    """A project with one package, and ``license`` in the license field of the registry."""
    if registry == "pypi":
        world.pypi["lib/1.0.0"] = {"info": {"version": "1.0.0", "license": license}}
        world.write("requirements.txt", "lib==1.0.0\n")
    else:
        world.publish("lib", "1.0.0", license)
        world.write("package.json", {"dependencies": {"lib": "1.0.0"}})


@pytest.mark.parametrize("registry", ["npm", "pypi"])
@pytest.mark.parametrize("unit", ["a", "-", "a-"])
def test_license_field_with_a_long_word_is_judged_at_once(world, registry, unit):
    declare(world, registry, f"Foo {(unit * 200_000)[:199_990]} bar")
    start = time.perf_counter()
    result = world.scan()
    assert time.perf_counter() - start < 10
    assert result.statuses == {"lib": ["warning"]}


def long_field(name, size):
    return f"{name} {'x ' * size}"[: size - 1] + "."


@pytest.mark.parametrize("registry", ["npm", "pypi"])
def test_license_field_over_the_limit_is_not_read(world, registry):
    """200,000 characters are read. One more, and nobody knows the license."""
    declare(world, registry, long_field("GPL-3.0-only", 200_000))
    assert world.scan().statuses == {"lib": ["violation"]}
    (world.home / "cache").rename(world.home / "old cache")
    declare(world, registry, long_field("GPL-3.0-only", 200_001))
    result = world.scan()
    assert (result.code, result.statuses) == (2, {"lib": ["warning"]})
    assert [finding["resolved_license"] for finding in result.findings] == ["UNKNOWN"]


@pytest.mark.parametrize("registry", ["npm", "pypi"])
@pytest.mark.parametrize("size", [200_001, 1_000_001])
def test_other_claims_do_not_clear_a_license_field_over_the_limit(world, registry, size):
    """The part that is not read can name a denied license."""
    declare(world, registry, long_field("GPL-3.0-only", size))
    if registry == "pypi":
        world.pypi["lib/1.0.0"]["info"]["classifiers"] = ["License :: OSI Approved :: MIT License"]
    world.clearly_defined[f"{registry}/{registry}{'js' if registry == 'npm' else ''}/-/lib/1.0.0"] = {"licensed": {"declared": "MIT"}}
    result = world.scan()
    assert (result.code, result.licenses) == (2, {("lib", "1.0.0"): None})


@pytest.mark.parametrize("registry", ["npm", "pypi"])
def test_license_expression_over_the_limit_is_not_read(world, registry):
    declare(world, registry, "MIT" + " OR MIT" * 30_000)
    if registry == "pypi":
        info = world.pypi["lib/1.0.0"]["info"]
        info["license_expression"] = info.pop("license")
    result = world.scan()
    assert (result.code, result.licenses) == (2, {("lib", "1.0.0"): None})


def test_long_line_of_underscores_in_a_license_file_is_read_at_once(world):
    world.write("LICENSE", f"{'_' * 480_000}\n{MIT}")
    start = time.perf_counter()
    result = world.scan(offline=True)
    assert time.perf_counter() - start < 5
    assert (result.code, result.licenses) == (0, {("LICENSE", "unknown"): "MIT"})


def test_old_cache_entry_is_not_used_for_the_latest_version(world):
    """LCC 2.0.3 kept the answer for "*" under another key and in a shape without the license."""
    from lcc.cache import Cache
    from lcc.config import load_config

    Cache(load_config()).set("npm::lib::*", {"name": "lib", "versions": {}})
    world.publish("lib", "1.0.0", "MIT")
    world.write("package.json", {"dependencies": {"lib": "*"}})
    result = world.scan()
    assert (result.code, result.licenses) == (0, {("lib", "1.0.0"): "MIT"})


def test_failed_lookup_is_in_the_report_and_not_in_the_cache(world):
    def no_network(*_: Any, **__: Any) -> None:
        raise requests.ConnectionError("no network")

    world.write("requirements.txt", "lib==1.0\n")
    world.monkeypatch.setattr(requests, "get", no_network)
    result = world.scan()
    assert result.code == 2
    errors = result.findings[0]["component"]["metadata"]["resolver_errors"]
    assert {"resolver": "registry", "error": "no answer from pypi.org: ConnectionError"} in errors
    world.monkeypatch.setattr(requests, "get", world.answer)
    world.pypi["lib/1.0"] = {"info": {"license_expression": "MIT"}}
    assert world.scan().code == 0


# --- The packages of the project ----------------------------------------------


def npm_lock(packages: dict[str, Any]) -> dict[str, Any]:
    return {"lockfileVersion": 3, "packages": packages}


LOCAL_DEPENDENCIES = {
    "npm file": {"package.json": {"dependencies": {"lib": "file:../lib"}}},
    "npm link": {"package.json": {"dependencies": {"lib": "link:../lib"}}},
    "npm git": {"package.json": {"dependencies": {"lib": "git+https://example.com/lib.git"}}},
    "npm GitHub": {"package.json": {"dependencies": {"lib": "other/lib"}}},
    "npm URL": {"package.json": {"dependencies": {"lib": "https://example.com/lib.tgz"}}},
    "npm alias": {"package.json": {"dependencies": {"lib": "npm:other@1.0.0"}}},
    "npm lock with a GitHub address": {
        "package-lock.json": npm_lock(
            {"": {"dependencies": {"lib": "^1"}}, "node_modules/lib": {"version": "1.0.0", "resolved": "https://codeload.github.com/o/lib/tar.gz/a"}}
        )
    },
    "pip git": {"requirements.txt": "git+https://example.com/lib.git@v1\n"},
    "pip editable": {"requirements.txt": "-e ../lib\n"},
    "pip address": {"requirements.txt": "lib @ https://example.com/lib.zip\n"},
    "poetry path": {"pyproject.toml": '[tool.poetry.dependencies]\nlib = { path = "../lib" }\n'},
    "poetry git": {"pyproject.toml": '[tool.poetry.dependencies]\nlib = { git = "https://example.com/lib.git" }\n'},
    "poetry lock": {"poetry.lock": '[[package]]\nname = "lib"\nversion = "1.0"\n[package.source]\ntype = "directory"\nurl = "../lib"\n'},
    "Pipfile": {"Pipfile": '[packages]\nlib = { path = "../lib" }\n'},
    "uv source": {"pyproject.toml": '[project]\ndependencies = ["lib"]\n[tool.uv.sources]\nlib = { git = "https://example.com/lib" }\n'},
    "go replace": {"go.mod": "module m\nrequire lib v1.0.0\nreplace lib => ../lib\n"},
}


@pytest.mark.parametrize("case", LOCAL_DEPENDENCIES)
def test_local_dependency_is_listed_and_never_looked_up(world, case):
    world.publish("lib", "1.0.0", "MIT")
    world.pypi["lib"] = world.pypi["lib/1.0"] = {"info": {"version": "1.0", "license_expression": "MIT"}}
    for name, content in LOCAL_DEPENDENCIES[case].items():
        world.write(name, content)
    result = world.scan()
    assert result.licenses == {("lib", "*"): None}
    assert result.code == 2
    assert world.requests == []


def test_own_packages_are_not_looked_up(world):
    world.write("LICENSE", MIT)
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "workspaces": ["packages/*"]})
    world.write("packages/a/package.json", {"name": "@me/a", "version": "1.0.0", "license": "MIT", "dependencies": {"@me/b": "workspace:*"}})
    world.write("packages/b/package.json", {"name": "@me/b", "version": "1.0.0", "license": "MIT"})
    world.write("pyproject.toml", '[project]\nname = "myproj"\nversion = "1.0"\n[project.optional-dependencies]\nall = ["myproj[dev]"]\n')
    result = world.scan()
    assert result.code == 0
    assert world.requests == []
    assert sorted(name for name, _ in result.licenses) == ["@me/a", "@me/b", "LICENSE", "app"]


def test_fork_with_the_name_of_a_project_package_is_listed(world):
    world.write("package.json", {"name": "app", "license": "MIT", "version": "1.0.0", "dependencies": {"@me/shared": "github:other/fork"}})
    world.write("shared/package.json", {"name": "@me/shared", "version": "1.0.0", "license": "MIT"})
    result = world.scan()
    assert result.versions("@me/shared") == ["*", "1.0.0"]
    assert result.licenses[("@me/shared", "*")] is None
    assert result.code == 2
    assert world.requests == []


def test_registry_package_with_the_name_of_an_example_is_looked_up(world):
    world.publish("foo", "2.0.0", "AGPL-3.0-only")
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"foo": "^2"}})
    world.write("examples/foo/package.json", {"name": "foo", "version": "2.0.0", "license": "MIT"})
    world.write(
        "package-lock.json",
        npm_lock(
            {
                "": {"name": "app", "version": "1.0.0", "dependencies": {"foo": "^2"}},
                "node_modules/foo": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-2.0.0.tgz"},
            }
        ),
    )
    result = world.scan()
    assert sorted(result.statuses["foo"]) == ["pass", "violation"]
    assert result.code == 2


@pytest.mark.parametrize("wanted", ["2.0.0", "^2", ">=1.1 <2", "~1.1", "1.x.y", "next"])
def test_version_that_does_not_fit_a_project_package_is_looked_up(world, wanted):
    world.publish("foo", "2.0.0", "AGPL-3.0-only")
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"foo": wanted}})
    world.write("examples/foo/package.json", {"name": "foo", "version": "1.0.0", "license": "MIT"})
    result = world.scan()
    assert len(result.statuses["foo"]) == 2
    assert world.asked_for("registry.npmjs.org/foo")
    assert result.code == 2


@pytest.mark.parametrize("wanted", ["1.0.0", "^1.0.0", "~1.0", "1.x", "*", ">=1 <2", "0.9 - 1.2", "^2 || ^1", "workspace:^", "file:packages/shared"])
def test_version_that_fits_a_project_package_is_that_package(world, wanted):
    world.publish("@me/shared", "1.0.0", "AGPL-3.0-only")
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "workspaces": ["packages/*"], "dependencies": {"@me/shared": wanted}})
    world.write("packages/shared/package.json", {"name": "@me/shared", "version": "1.0.0", "license": "MIT"})
    result = world.scan()
    assert result.versions("@me/shared") == ["1.0.0"]
    assert world.requests == []
    assert result.code == 0


@pytest.mark.parametrize(
    ("line", "is_listed"),
    [
        # pip gets the name from PyPI, and only a path means the folder.
        ("myproj", True),
        ("myproj[dev]", True),
        ("myproj==1.0", True),
        ("myproj>=1.0", True),
        ("-e .", False),
        (".[dev]", False),
        ("myproj>=2", True),
        ("myproj==0.9", True),
        ("myproj @ git+https://host/other-fork", True),
        ("-e git+https://host/other-fork#egg=myproj", True),
        ("../myproj", True),
    ],
)
def test_python_own_name(world, line, is_listed):
    world.write("pyproject.toml", '[project]\nname = "myproj"\nversion = "1.0"\n')
    world.write("requirements.txt", f"{line}\n")
    result = world.scan()
    assert bool(result.licenses) is is_listed
    assert result.code == (2 if is_listed else 0)
    assert result.errors == []


def test_python_name_of_another_project_in_the_folder_is_listed(world):
    world.write("examples/one/pyproject.toml", '[project]\nname = "requests"\n')
    world.write("requirements.txt", "requests\n")
    result = world.scan()
    assert result.versions("requests") == ["*"]
    assert result.code == 2


# --- Lockfiles ----------------------------------------------------------------

PNPM_5 = "lockfileVersion: 5.4\nspecifiers:\n  bad: ^1\n  '@s/good': ^1\ndependencies:\n  bad: 1.0.0\n  '@s/good': 1.1.0\npackages:\n\n  /bad/1.0.0:\n    resolution: {integrity: sha512-a}\n\n  /@s/good/1.1.0:\n    resolution: {integrity: sha512-b}\n"
PNPM_6 = "lockfileVersion: '6.0'\ndependencies:\n  bad:\n    specifier: ^1\n    version: 1.0.0\n  '@s/good':\n    specifier: ^1\n    version: 1.1.0(bad@1.0.0)\npackages:\n\n  /bad@1.0.0:\n    resolution: {integrity: sha512-a}\n\n  /@s/good@1.1.0(bad@1.0.0):\n    resolution: {integrity: sha512-b}\n"
PNPM_9 = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      bad:\n        specifier: ^1\n        version: 1.0.0\n      '@s/good':\n        specifier: ^1\n        version: 1.1.0(bad@1.0.0)\npackages:\n\n  bad@1.0.0:\n    resolution: {integrity: sha512-a}\n\n  '@s/good@1.1.0':\n    resolution: {integrity: sha512-b}\n\nsnapshots:\n\n  bad@1.0.0: {}\n\n  '@s/good@1.1.0(bad@1.0.0)':\n    dependencies:\n      bad: 1.0.0\n"
# pnpm 11 and later: the first document is about pnpm itself. Version 13 is JSON with other names.
_PNPM_ITSELF = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages: {}\n\n---\n"
PNPM_9_TWO_PARTS = _PNPM_ITSELF + PNPM_9
PNPM_13 = _PNPM_ITSELF + """{
\t"lockfileVersion": "13.0",
\t"projects": {".": {"dependencies": {
\t\t"bad": {"specifier": "^1", "version": "1.0.0"},
\t\t"@s/good": {"specifier": "^1", "version": "1.1.0"},
\t}}},
\t"packages": {"bad@1.0.0": {"integrity": "sha512-a"}, "@s/good@1.1.0": {"integrity": "sha512-b", "dependencies": {"bad": "1.0.0"}}},
}
"""
YARN_1 = '# yarn lockfile v1\n\n\nbad@^1:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/bad/-/bad-1.0.0.tgz#a"\n\n"@s/good@^1", "@s/good@^1.1":\n  version "1.1.0"\n  resolved "https://registry.yarnpkg.com/@s/good/-/good-1.1.0.tgz#b"\n'
YARN_3 = '# This file is generated by running "yarn install"\n\n__metadata:\n  version: 6\n\n"bad@npm:^1":\n  version: 1.0.0\n  resolution: "bad@npm:1.0.0"\n  linkType: hard\n\n"@s/good@npm:^1":\n  version: 1.1.0\n  resolution: "@s/good@npm:1.1.0"\n  linkType: hard\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n  dependencies:\n    bad: ^1\n  linkType: soft\n'


@pytest.mark.parametrize(
    ("name", "content"),
    [("pnpm-lock.yaml", PNPM_5), ("pnpm-lock.yaml", PNPM_6), ("pnpm-lock.yaml", PNPM_9),
     ("pnpm-lock.yaml", PNPM_9_TWO_PARTS), ("pnpm-lock.yaml", PNPM_13), ("yarn.lock", YARN_1), ("yarn.lock", YARN_3)],
    ids=["pnpm 5", "pnpm 6", "pnpm 9", "pnpm 9 with two parts", "pnpm 13", "yarn 1", "yarn 3"],
)
def test_lockfile_lists_every_package_once(world, name, content):
    world.publish("bad", "1.0.0", "AGPL-3.0-only")
    world.publish("@s/good", "1.1.0", "MIT")
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"bad": "^1", "@s/good": "^1"}})
    world.write(name, content)
    result = world.scan()
    assert sorted(result.licenses) == [("@s/good", "1.1.0"), ("app", "1.0.0"), ("bad", "1.0.0")]
    assert result.statuses == {"app": ["pass"], "bad": ["violation"], "@s/good": ["pass"]}
    assert result.code == 2


def test_folder_of_the_project_in_a_pnpm_lockfile_is_one_component(world):
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"foo": "file:libs/foo", "bar": "file:../bar"}})
    world.write("libs/foo/package.json", {"name": "foo", "version": "2.0.0", "license": "MIT"})
    world.write(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n        specifier: file:libs/foo\n        version: file:libs/foo\n"
        "      bar:\n        specifier: file:../bar\n        version: file:../bar\n"
        "packages:\n  foo@file:libs/foo:\n    resolution: {directory: libs/foo, type: directory}\n"
        "  bar@file:../bar:\n    resolution: {directory: ../bar, type: directory}\n",
    )
    result = world.scan()
    assert result.licenses == {("app", "1.0.0"): "MIT", ("foo", "2.0.0"): "MIT", ("bar", "*"): None}
    assert result.code == 2
    assert world.requests == []


def test_other_range_than_in_the_lockfile_is_a_component_of_its_own(world):
    world.publish("foo", "1.0.0", "MIT")
    world.publish("foo", "2.0.0", "AGPL-3.0-only")
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"foo": "^1"}})
    world.write(
        "package-lock.json",
        npm_lock({"": {"dependencies": {"foo": "^1"}}, "node_modules/foo": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"}}),
    )
    world.write("examples/app/package.json", {"name": "example", "version": "1.0.0", "license": "MIT", "dependencies": {"foo": "^2"}})
    result = world.scan()
    assert result.versions("foo") == ["1.0.0", "2.0.0"]
    assert sorted(result.statuses["foo"]) == ["pass", "violation"]
    assert result.code == 2


def test_linked_package_and_an_older_one_from_the_registry(world):
    """One lockfile can hold ``foo`` as a workspace link and another ``foo`` from the registry."""
    world.publish("foo", "0.9.0", "MIT")
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "workspaces": ["foo"], "dependencies": {"foo": "^1", "old": "^1"}})
    world.write("foo/package.json", {"name": "foo", "version": "1.0.0", "license": "MIT"})
    world.publish("old", "1.0.0", "MIT")
    world.write(
        "package-lock.json",
        npm_lock(
            {
                "": {"dependencies": {"foo": "^1", "old": "^1"}},
                "foo": {"version": "1.0.0"},
                "node_modules/foo": {"resolved": "foo", "link": True},
                "node_modules/old": {"version": "1.0.0", "dependencies": {"foo": "0.9.0"}},
                "node_modules/old/node_modules/foo": {"version": "0.9.0"},
            }
        ),
    )
    result = world.scan()
    assert result.versions("foo") == ["0.9.0", "1.0.0"]
    assert result.code == 0


# --- Python lists --------------------------------------------------------------


def test_every_package_of_a_pip_compile_file_is_listed(world):
    world.write(
        "requirements.txt",
        "#\n# This file is autogenerated by pip-compile\n#\n"
        "certifi==2024.2.2 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n    # via requests\n"
        "requests[socks]==2.31.0 ; python_version >= '3.8' \\\n    --hash=sha256:cc\n    # via -r requirements.in\n"
        "urllib3==2.2.0 --hash=sha256:dd\n",
    )
    result = world.scan(offline=True)
    assert sorted(result.licenses) == [("certifi", "2024.2.2"), ("requests", "2.31.0"), ("urllib3", "2.2.0")]
    assert result.errors == []


def test_pip_options_are_not_an_error(world):
    world.write(
        "requirements.txt",
        "-i https://example.com/simple\n-f ./wheels\n--index-url https://example.com/simple\n--extra-index-url=https://example.com\n"
        "-c constraints.txt\n--no-binary :all:\n--trusted-host example.com\n--pre\n-r more.txt\n",
    )
    world.write("more.txt", "lib==1.0\n-r requirements.txt\n")
    result = world.scan(offline=True)
    assert result.errors == []
    assert list(result.licenses) == [("lib", "1.0")]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("./libs/foo", "foo"),
        ("-e ./libs/foo", "foo"),
        ("wheels/foo-1.0-py3-none-any.whl", "foo"),
        ("git+https://example.com/me/foo.git@v1", "foo"),
        ("-e git+ssh://git@example.com/me/repo.git#egg=foo", "foo"),
        ("https://example.com/foo-1.0.tar.gz", "foo"),
    ],
)
def test_requirement_from_another_place_is_listed(world, line, name):
    world.write("requirements.txt", f"{line}\n")
    result = world.scan()
    assert result.licenses == {(name, "*"): None}
    assert (result.code, result.errors, world.requests) == (2, [], [])


@pytest.mark.parametrize("line", ["-r missing.txt", "-r ../outside.txt", "--requirement=missing.txt", "what is this", "--unknown-option x"])
def test_requirement_line_that_cannot_be_read_is_an_error(world, line):
    (world.home / "outside.txt").write_text("lib\n")
    world.write("requirements.txt", f"{line}\n")
    result = world.scan(offline=True)
    assert len(result.errors) == 1
    assert str(world.root / "requirements.txt") in result.errors[0]


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("environment.yml", "dependencies:\n  - numpy>=1.20\n  - scipy=1.11.4\n  - pip:\n    - rich==13.7.0\n", [("numpy", "*"), ("rich", "13.7.0"), ("scipy", "1.11.4")]),
        ("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.11"\nnumpy = "^1.20"\nrich = "13.7.0"\n', [("numpy", "*"), ("rich", "13.7.0")]),
        ("requirements.txt", "numpy==1.*\nrich===13.7.0\n", [("numpy", "*"), ("rich", "13.7.0")]),
        ("setup.py", "from setuptools import setup\ndeps = ['numpy>=1']\ndeps.append('rich==13.7.0')\nsetup(install_requires=deps)\n", [("numpy", "*"), ("rich", "13.7.0")]),
        ("setup.py", "import setuptools\nsetuptools.setup(install_requires=['rich==13.7.0'])\n", [("rich", "13.7.0")]),
    ],
)
def test_python_versions(world, name, content, expected):
    world.write(name, content)
    result = world.scan(offline=True)
    assert sorted(result.licenses) == expected
    assert result.errors == []


UNREAD_LISTS = {
    "setup.py": "from setuptools import setup\nsetup(name='x', install_requires=open('deps').read().split())\n",
    "setup.cfg": "[metadata]\nname = x\n[options]\ninstall_requires = attr: x.NEEDS\n",
    "pyproject.toml": '[project]\nname = "x"\ndynamic = ["dependencies"]\n',
}


@pytest.mark.parametrize("name", UNREAD_LISTS)
def test_dependency_list_that_cannot_be_read(world, name):
    world.write(name, UNREAD_LISTS[name])
    alone = world.scan(offline=True)
    assert len(alone.errors) == 1
    assert name in alone.errors[0]
    assert alone.warnings == []

    world.write("requirements.txt", "# nothing here\n")
    assert len(world.scan(offline=True).errors) == 1

    world.write("requirements.txt", "lib==1.0\n")
    beside = world.scan(offline=True)
    assert beside.errors == []
    assert len(beside.warnings) == 1
    assert name in beside.warnings[0]


# --- Files that cannot be read --------------------------------------------------

BROKEN = {
    "package.json": '{"dependencies": {',
    "package-lock.json": "{",
    "pnpm-lock.yaml": "packages: [\n",
    "yarn.lock": '<<<<<<< HEAD\na@^1:\n  version "1.0.0"\n',
    "pom.xml": "<project><dependencies>",
    "Cargo.toml": "[dependencies\n",
    "Cargo.lock": "[[package]\n",
    "app.csproj": "<Project>",
    "packages.config": "<packages>",
    "project.json": "{",
    "setup.py": "setup(install_requires=[\n",
    "pyproject.toml": "[project\n",
    "Pipfile": "[packages\n",
    "poetry.lock": "[[package]\n",
    "environment.yml": "dependencies: [\n",
    "requirements.txt": b"\xff\xfe\xfd lib\n",
}


@pytest.mark.parametrize("name", BROKEN)
def test_broken_manifest_is_one_error(world, name):
    world.write(name, BROKEN[name])
    errors = world.scan(offline=True).errors
    assert len(errors) == 1
    assert errors[0].startswith(f"could not read {world.root / name}: ")
    assert world.scan("--exclude", name, offline=True).errors == []


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read everything")
@pytest.mark.parametrize("name", ["package.json", "requirements.txt", "pom.xml", "Gemfile", "build.gradle", "go.mod", "sub/package.json"])
def test_manifest_without_read_permission_is_one_error(world, name):
    path = world.write(name, "x")
    world.write("LICENSE", MIT)
    path.chmod(0)
    try:
        result = world.scan(offline=True)
        assert result.errors == [f"could not read {path}: Permission denied"]
        assert result.statuses == {"LICENSE": ["pass"]}
        assert world.scan("--exclude", name, offline=True).errors == []
    finally:
        path.chmod(0o600)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read everything")
@pytest.mark.parametrize("name", ["closed", "a/closed"])
@pytest.mark.parametrize("mode", [0, 0o400])
def test_folder_without_permission_is_an_error(world, name, mode):
    folder = world.write(f"{name}/package.json", "{}").parent
    world.write("LICENSE", MIT)
    folder.chmod(mode)
    try:
        result = world.scan(offline=True)
        shown = folder if mode == 0 else folder / "package.json"
        assert result.errors == [f"could not read {shown}: Permission denied"]
        assert result.statuses == {"LICENSE": ["pass"]}
        assert world.scan("--exclude", "closed", offline=True).errors == []
    finally:
        folder.chmod(0o700)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can read everything")
def test_license_file_without_read_permission_is_unknown(world):
    path = world.write("LICENSE", MIT)
    path.chmod(0)
    try:
        result = world.scan(offline=True)
        assert result.code == 2
        assert result.findings[0]["component"]["metadata"]["resolver_errors"] == [
            {"resolver": "filesystem", "error": "could not read LICENSE: Permission denied"}
        ]
    finally:
        path.chmod(0o600)


def test_byte_order_marks_are_read(world):
    world.write("package.json", b"\xef\xbb\xbf" + b'{"dependencies": {"lib": "1.0.0"}}')
    world.write("requirements.txt", "flask==3.0.0\n".encode("utf-16"))
    result = world.scan(offline=True)
    assert sorted(result.licenses) == [("flask", "3.0.0"), ("lib", "1.0.0")]
    assert result.errors == []


def test_error_in_one_detector_does_not_stop_the_others(world):
    from lcc.detection.python import PythonDetector

    def broken(*_: Any) -> None:
        raise RuntimeError("boom")

    world.monkeypatch.setattr(PythonDetector, "discover", broken)
    world.write("requirements.txt", "lib\n")
    world.write("LICENSE", text("SSPL-1.0"))
    result = world.scan(offline=True)
    assert result.statuses == {"LICENSE": ["violation"]}
    assert len(result.errors) == 1
    assert "python detector stopped (RuntimeError: boom)" in result.errors[0]


@pytest.mark.parametrize("folder", [".venv", "venv", "node_modules", "lib/site-packages", ".git"])
def test_broken_manifest_of_an_installed_package_is_no_error(world, folder):
    for name, content in BROKEN.items():
        world.write(f"{folder}/x/{name}", content)
    result = world.scan(offline=True)
    assert (result.errors, result.licenses) == ([], {})


EXCLUDED = {
    "maven": {"pom.xml": DEPENDENCY_FILES["pom.xml"][0]},
    "gradle": {"build.gradle": DEPENDENCY_FILES["build.gradle"][0], "gradle.lockfile": "a:b:1=x\n"},
    "cargo": {"Cargo.toml": DEPENDENCY_FILES["Cargo.toml"][0]},
    "go": {"go.mod": DEPENDENCY_FILES["go.mod"][0]},
    "ruby": {"Gemfile": "gem 'lib'\n"},
    "dotnet": {"app.csproj": DEPENDENCY_FILES["app.csproj"][0]},
    "models": {"x.gguf": "GGUF", "x.onnx": "", "config.json": MODEL_CONFIG, "model.safetensors": ""},
    "model names": {"load.py": 'AutoModel.from_pretrained("meta-llama/Llama-3.1-8B")\n'},
    "datasets": {"dataset_infos.json": "{}", "train.arrow": ""},
}


@pytest.mark.parametrize("case", EXCLUDED)
def test_every_detector_honours_exclude(world, case):
    for name, content in EXCLUDED[case].items():
        world.write(name, content)
    assert world.scan(offline=True).licenses
    patterns = [part for name in EXCLUDED[case] for part in ("--exclude", name)]
    assert world.scan(*patterns, offline=True).licenses == {}


@pytest.mark.parametrize("folder", ["build", "venv/project", "node_modules", "dist"])
def test_name_of_a_folder_above_the_project_does_not_matter(world, folder):
    world.publish("lib", "1.0.0", "AGPL-3.0-only")
    world.write(f"{folder}/package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"lib": "1.0.0"}})
    world.write(f"{folder}/requirements.txt", "flask==3.0.0\n")
    result = world.scan(target=str(world.root / folder))
    assert sorted(result.licenses) == [("app", "1.0.0"), ("flask", "3.0.0"), ("lib", "1.0.0")]
    assert result.statuses["lib"] == ["violation"]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("implementation libs.androidx.core", "libs.androidx.core"),
        ("implementation(libs.androidx.core)", "libs.androidx.core"),
        ("implementation(platform(libs.compose.bom))", "libs.compose.bom"),
        ("testImplementation(libs.bundles.test)", "libs.bundles.test"),
    ],
)
def test_gradle_catalog_name_is_listed(world, line, name):
    world.write("build.gradle.kts", f"dependencies {{\n    {line}\n}}\n")
    result = world.scan()
    assert result.licenses == {(name, "*"): None}
    assert result.code == 2


# --- Only a closed list of forms is a choice ----------------------------------

SPLITS = {
    "version in brackets": ("Dual licensed under MIT (version 1.x) and SSPL-1.0 (version 2.x).", None),
    "library and program": ("Dual licensed: MIT for the library and SSPL-1.0 for the program.", "violation"),
    "the library is, the program is": ("Dual licensed: the library is MIT and the program is SSPL-1.0.", "violation"),
    "all files": ("All files in this repository are licensed under MIT or SSPL-1.0.", "violation"),
}


@pytest.mark.parametrize("case", SPLITS)
def test_split_in_a_license_file_needs_both_licenses(world, case):
    sentence, status = SPLITS[case]
    world.write("LICENSE", f"{sentence}\n")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (2, {"LICENSE": [status or "warning"]})


@pytest.mark.parametrize("case", SPLITS)
def test_split_in_a_readme_needs_both_licenses(world, case):
    assert readme_result(world, f"# X\n\n## License\n\n{SPLITS[case][0]}\n") == (2, "violation")


@pytest.mark.parametrize("sentence", ["Dual licensed: MIT with SSPL-1.0", "Dual licensed: MIT under SSPL-1.0", "MIT with SSPL-1.0, at your option."])
def test_with_and_under_are_no_choice(world, sentence):
    world.write("LICENSE", f"{sentence}\n")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (2, {"LICENSE": ["violation"]})


@pytest.mark.parametrize("sentence", ["Licensed under either of MIT or SSPL-1.0, at your option.", "Dual licensed under MIT and SSPL-1.0."])
def test_plain_choice_in_a_license_file_passes(world, sentence):
    world.write("LICENSE", f"{sentence}\n")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (0, {"LICENSE": ["pass"]})


@pytest.mark.parametrize("text", ["MIT License\n\nSee LICENSE-EE\n", "MIT License, see LICENSE.commercial\n"])
def test_license_file_that_points_to_other_terms_is_unknown(world, text):
    world.write("LICENSE", text)
    result = world.scan(offline=True)
    assert (result.code, result.licenses) == (2, {("LICENSE", "unknown"): None})


# --- A copyright line has only names, years and addresses ---------------------

COPYRIGHT_LINES = [
    "Copyright 2024 Acme (with Commons Clause)",
    "Copyright 2024 Acme\nCommons Clause v1.0",
    "Copyright 2024 Acme (GPL-3.0)",
    "Copyright 2024 Acme, SSPL-1.0",
    "Copyright 2024 Acme. Strictly private",
    "Portions Copyright Foo, LGPL",
    "Copyright 2024 Acme\nSee EULA.txt",
    "Copyright 2024 Acme, Affero",
    "Copyright 2024 Acme, Hippocratic",
    "Copyright 2024 Acme, Delayed Open Source",
    "Copyright 2024 Acme, Noncompete",
    "Copyright 2024 Acme, Community Edition",
    "Copyright 2024 Acme, acme.com/license",
    "Copyright 2024 Acme acme.com/terms",
    "Copyright 2024 Acme acme.com/eula.html",
]


@pytest.mark.parametrize("line", COPYRIGHT_LINES)
def test_terms_on_the_copyright_line_make_the_text_unknown(world, line):
    content = MIT.replace("Copyright (c) 2024 The Authors", line)
    assert line in content
    world.write("LICENSE", content)
    result = world.scan(offline=True)
    assert (result.code, result.licenses) == (2, {("LICENSE", "unknown"): None})


@pytest.mark.parametrize(
    "line",
    [
        "Copyright (c) 2016-2020 Apollo Graph, Inc. (Formerly Meteor Development Group, Inc.)",
        "Copyright 2017 Paul Ganssle (Google)",
        "Copyright (C) 2008 The Android Open Source Project",
        "Copyright (c) 2010-2026 Google LLC. https://angular.dev/license",
    ],
)
def test_unusual_name_on_the_copyright_line_passes(world, line):
    world.write("LICENSE", MIT.replace("Copyright (c) 2024 The Authors", line))
    result = world.scan(offline=True)
    assert (result.code, result.licenses) == (0, {("LICENSE", "unknown"): "MIT"})


@pytest.mark.parametrize("tag", ["MIT with additional terms", "MIT (evaluation)", "MIT + Commons Clause"])
def test_tag_with_more_than_a_license_is_unknown(world, tag):
    world.write("LICENSE", f"SPDX-License-Identifier: {tag}\n")
    result = world.scan(offline=True)
    assert (result.code, result.licenses) == (2, {("LICENSE", "unknown"): None})
    assert result.statuses == {"LICENSE": ["warning"]}


def test_tag_above_a_text_that_cannot_be_read_still_names_a_denied_license(world):
    world.write("LICENSE", f"SPDX-License-Identifier: SSPL-1.0\n\n{PAID_USE}\n")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (2, {"LICENSE": ["violation"]})


def test_old_spdx_id_with_an_exception_is_a_license(world):
    world.write("LICENSE", "SPDX-License-Identifier: GPL-2.0-with-classpath-exception\n")
    result = world.scan(policy=policy(world, "['*']"), offline=True)
    assert (result.code, result.statuses) == (0, {"LICENSE": ["pass"]})


# --- A second license is never dropped ----------------------------------------

SECOND_LICENSES = [
    "Code is MIT. Data is Creative Commons BY-NC 4.0.",
    "MIT. The server is under BUSL.",
    "MIT. Server under ELv2",
    "Code: MIT. Weights: OpenRAIL-M.",
    "MIT, except for the ee folder which is under a commercial license.",
    "MIT. Commercial users must buy a license.",
    "Creative Commons BY-NC 4.0",
    "BUSL",
    "MIT. Parts are Affero licensed.",
    "MIT. Contains copyleft code.",
    "MIT. Some files have another license, see headers.",
    "MIT. Pro edition: see acme.com/pro",
    "MIT. You can't sell it.",
    "MIT. Don't use it to train AI models.",
    "MIT for hobby projects.",
    "MIT during the beta.",
    "MIT, limited to 5 seats.",
    "MIT. For evaluation.",
    "MIT. Hosting it as a service is off limits.",
]


@pytest.mark.parametrize("sentence", SECOND_LICENSES)
def test_second_license_in_a_readme_is_not_dropped(world, sentence):
    """LCC cannot read the second license, so the result is a warning. It was a pass."""
    assert readme_result(world, f"# X\n\n## License\n\n{sentence}\n") == (0, "warning")


@pytest.mark.parametrize("sentence", ["MIT", "Licensed under the MIT License.", "MIT. See LICENSE for details."])
def test_readme_that_repeats_the_license_passes(world, sentence):
    assert readme_result(world, f"# X\n\n## License\n\n{sentence}\n") == (0, "pass")


@pytest.mark.parametrize("kind", ["model", "dataset"])
@pytest.mark.parametrize(
    ("sentence", "status"),
    [
        ("The weights are Creative Commons BY-NC 4.0.", "warning"),
        ("Weights: OpenRAIL-M", "warning"),
        ("You must not use this model for commercial purposes.", "warning"),
        ("A model for text.", "pass"),
    ],
)
def test_second_license_in_a_card_is_not_dropped(world, kind, sentence, status):
    if kind == "model":
        world.write("config.json", MODEL_CONFIG)
        world.write("model.safetensors", "")
    else:
        world.write("dataset_info.json", "{}")
        world.write("train.arrow", "")
    world.write("README.md", f"---\nlicense: mit\n---\n# M\n\n{sentence}\n")
    result = world.scan(offline=True)
    assert (result.code, [item for statuses in result.statuses.values() for item in statuses]) == (0, [status])


@pytest.mark.parametrize("name", [".DS_Store", "Thumbs.db", "desktop.ini", ".gitattributes", ".gitignore", "Modelfile", "README.rst", "params"])
def test_harmless_file_beside_a_weight_file_keeps_its_license(world, name):
    world.write("x.gguf", "GGUF")
    world.write("LICENSE", MIT)
    world.write(name, "x\n")
    result = world.scan(offline=True)
    assert (result.code, result.licenses[("x", "unknown")]) == (0, "MIT")


# --- Names of license files ---------------------------------------------------


@pytest.mark.parametrize("name", ["LICENSE.pdf", "LICENSE.docx", "LICENCE.pdf", "COPYING.zip", "LICENSE.gz", "LICENSE.csv", "LICENSE.tmpl", "UNLICENSE.pdf", "license.zip", "license.gz", "copying.tar.gz"])
def test_license_file_that_lcc_cannot_open_is_an_unknown_component(world, name):
    world.write(name, "%PDF-1.4 x")
    result = world.scan(offline=True)
    assert result.code == 2
    assert list(result.licenses.values()) == [None]


@pytest.mark.parametrize(
    "name",
    [
        "docs/license-scanning.md",
        "license_header.txt",
        "license-report.html",
        "docs/notice-period.md",
        "src/copying-files.md",
        "license.properties",
        "license-checker.test.snap",
    ],
)
def test_document_about_licenses_is_not_a_license_file(world, name):
    world.write("LICENSE", MIT)
    world.write(name, "How we work with licenses.\n")
    result = world.scan(offline=True)
    assert (result.code, result.statuses) == (0, {"LICENSE": ["pass"]})


@pytest.mark.parametrize("name", ["LICENSES/SSPL-1.0.txt", "LICENSE-SSPL", "LICENSE.third-party", "COPYING.LESSER", "LICENSE-3RD-PARTY.txt"])
def test_every_kind_of_license_file_is_found(world, name):
    world.write("LICENSE", MIT)
    world.write(name, text("SSPL-1.0"))
    result = world.scan(offline=True)
    assert result.code == 2
    assert "violation" in [status for statuses in result.statuses.values() for status in statuses]


def test_long_file_name_does_not_stop_the_scan(world):
    world.write("LICENSE", MIT)
    world.write("ab_" * 82 + ".txt", "")
    start = time.perf_counter()
    assert world.scan(offline=True).code == 0
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    "name",
    ["CMakeLists.txt", "Makefile", "Dockerfile", "environment.yml", "composer.json", "package-lock.json", "pubspec.yaml", "run.sh", "src/main.c"],
)
def test_weight_file_of_a_program_does_not_get_its_license(world, name):
    world.write("LICENSE", MIT)
    world.write("weights.gguf", "GGUF")
    world.write(name, "{}" if name.endswith(".json") else "")
    result = world.scan(offline=True)
    assert result.code == 2
    assert result.licenses[("weights", "unknown")] is None


@pytest.mark.parametrize("name", [None, "README.md", "tokenizer.json", "images/a.png"])
def test_weight_file_in_a_model_folder_gets_the_license_of_the_folder(world, name):
    world.write("LICENSE", MIT)
    world.write("weights.gguf", "GGUF")
    if name:
        world.write(name, "{}")
    result = world.scan(offline=True)
    assert (result.code, result.licenses[("weights", "unknown")]) == (0, "MIT")


# --- The registry and ClearlyDefined ------------------------------------------

FILE_SCAN = (
    "(GPL-3.0-only AND GPL-3.0-or-later AND LicenseRef-scancode-unknown-license-reference AND MIT) "
    "OR (GPL-3.0-only AND LicenseRef-scancode-unknown-license-reference AND MIT)"
)


@pytest.mark.parametrize(
    ("scan", "code", "status"),
    [(FILE_SCAN, 0, "pass"), (f"{FILE_SCAN} AND AGPL-3.0-only", 2, "violation")],
    ids=["only repeats the choice", "finds one more license"],
)
def test_choice_of_the_registry_and_a_scan_of_the_files(world, scan, code, status):
    """ClearlyDefined lists what is in the files of jszip. npm says that it is a choice."""
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"jszip": "3.10.1"}})
    world.publish("jszip", "3.10.1", "(MIT OR GPL-3.0-or-later)")
    world.clearly_defined["npm/npmjs/-/jszip/3.10.1"] = {"licensed": {"declared": scan}, "scores": {"legal": 80}}
    result = world.scan(policy=policy(world, "[MIT]", "['GPL-*', 'AGPL-*']"))
    assert (result.code, result.statuses["jszip"]) == (code, [status])
    assert world.asked_for("clearlydefined")
