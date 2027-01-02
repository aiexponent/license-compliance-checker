"""Which files can prove the license of a component."""

from __future__ import annotations

from pathlib import Path

import pytest

from lcc.models import Component, ComponentType
from lcc.resolution.assets import (
    NO_REGISTRY_KEY,
    PROJECT_KEY,
    absolute_path,
    in_registry,
    license_files,
    readme_files,
    relative_name,
)


def component(root: Path, kind: ComponentType, path: str | None, **metadata: object) -> Component:
    place = Path(path) if path is not None else None
    return Component(type=kind, name="x", version="1", path=place, metadata={"project_root": str(root), **metadata})


@pytest.fixture
def root(tmp_path: Path) -> Path:
    for name in ("LICENSE", "README.md", "model/LICENSE", "model/README.md", "model/config.json", "sub/README.md", "other/LICENSE", "other/README.md"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("x")
    return tmp_path


def names(files: list[Path], root: Path) -> list[str]:
    return [path.relative_to(root).as_posix() for path in files]


@pytest.mark.parametrize("kind", [kind for kind in ComponentType if kind.value not in {"generic", "ai_model", "dataset"}])
@pytest.mark.parametrize("path", [None, "package.json", "."])
def test_dependency_has_no_files(root, kind, path):
    item = component(root, kind, path)
    assert (license_files(item), readme_files(item)) == ([], [])


def test_project_package_has_the_files_next_to_its_manifest(root):
    assert names(license_files(component(root, ComponentType.JAVA, "pom.xml", **{PROJECT_KEY: True})), root) == ["LICENSE"]
    assert license_files(component(root, ComponentType.JAVA, "sub/pom.xml", **{PROJECT_KEY: True})) == []


def test_license_file_is_its_own_and_has_the_readmes_up_to_the_next_license(root):
    item = component(root, ComponentType.GENERIC, "LICENSE")
    assert names(license_files(item), root) == ["LICENSE"]
    assert names(readme_files(item), root) == ["README.md", "sub/README.md"]
    assert names(readme_files(item, ["sub"]), root) == ["README.md"]


def test_model_folder(root):
    item = component(root, ComponentType.AI_MODEL, "model")
    assert names(license_files(item), root) == ["model/LICENSE"]
    (root / "model" / "setup.py").write_text("")
    assert license_files(item) == []


def test_weight_file_next_to_code(root):
    (root / "x.gguf").write_text("")
    item = component(root, ComponentType.AI_MODEL, "x.gguf")
    assert names(license_files(item), root) == ["LICENSE"]
    (root / "run.py").write_text("")
    assert license_files(item) == []


@pytest.mark.parametrize("name", ["Makefile", "Dockerfile", "CMakeLists.txt", "run.sh", "data.xyz", "lib/main.c"])
def test_weight_file_in_a_program_has_no_files(root, name):
    (root / "x.gguf").write_text("")
    (root / name).parent.mkdir(exist_ok=True)
    (root / name).write_text("")
    assert license_files(component(root, ComponentType.AI_MODEL, "x.gguf")) == []


def test_model_named_by_its_hub_id_has_no_files(root):
    assert license_files(component(root, ComponentType.AI_MODEL, str(root / "model"), source="hub_api")) == []


def test_path_is_never_relative_to_the_current_folder(root, monkeypatch):
    monkeypatch.chdir(root)
    item = Component(type=ComponentType.GENERIC, name="LICENSE", version="1", path=Path("LICENSE"))
    assert absolute_path(item, Path("LICENSE")) is None
    assert license_files(item) == []


def test_names_in_the_report_are_relative(root):
    item = component(root, ComponentType.GENERIC, "LICENSE")
    assert relative_name(item, root / "model" / "LICENSE") == "model/LICENSE"
    assert relative_name(item, Path("/elsewhere/LICENSE")) == "/elsewhere/LICENSE"


@pytest.mark.parametrize(("metadata", "expected"), [({}, True), ({PROJECT_KEY: True}, False), ({NO_REGISTRY_KEY: True}, False)])
def test_in_registry(tmp_path, metadata, expected):
    assert in_registry(component(tmp_path, ComponentType.JAVASCRIPT, None, **metadata)) is expected
