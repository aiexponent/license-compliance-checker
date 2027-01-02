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

"""Which files on disk can prove the license of a component.

A license file describes the project it ships with. A dependency that is only
named in a manifest has no files here, so the license next to that manifest says
nothing about it. Resolvers that read local files must ask this module.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from lcc.models import Component, ComponentType
from lcc.utils.fs import INSTALLED_PACKAGES, is_excluded, is_license_file, is_notice_file
from lcc.utils.text import word_set

# Set by detectors on a package of the scanned project itself.
PROJECT_KEY = "is_project"
# Set by detectors on a package that no registry has under this name: a local path, git, a URL, a workspace or an alias.
NO_REGISTRY_KEY = "not_in_registry"

_MODELS = frozenset({ComponentType.AI_MODEL, ComponentType.DATASET})
_SOFTWARE_MANIFESTS = word_set(
    "pyproject.toml setup.py setup.cfg requirements.txt pipfile package.json pom.xml build.gradle build.gradle.kts "
    "cargo.toml go.mod gemfile cmakelists.txt makefile gnumakefile dockerfile containerfile docker-compose.yml compose.yml environment.yml "
    "environment.yaml composer.json package-lock.json tsconfig.json deno.json pubspec.yaml vcpkg.json conanfile.txt constraints.txt meson.build"
)
_SOFTWARE_SUFFIXES = frozenset({".csproj", ".fsproj", ".vbproj", ".sln", ".gemspec"})
_SOURCE_SUFFIXES = word_set(
    ".py .ipynb .js .mjs .ts .jsx .tsx .go .rs .java .kt .scala .c .cc .cpp .h .hpp .cs .rb .php .swift .r .jl .m .mm .lua .dart .zig .sh"
)
# What the folder of a published weight file holds besides the license and the model card.
_MODEL_SUFFIXES = word_set(
    ".gguf .onnx .onnx_data .safetensors .bin .h5 .msgpack .ckpt .pt .pth .npz .json .jsonl .model .vocab .spm .tiktoken .txt .md .jinja "
    ".png .jpg .jpeg .gif .webp .svg .pdf"
)
# Files of Git, of the operating system and of Ollama. They say nothing about the license.
_MODEL_FILES = word_set(".gitattributes .gitignore .ds_store thumbs.db desktop.ini modelfile params readme readme.rst readme.adoc readme.html")


def is_project(component: Component) -> bool:
    """True for a package of the scanned project, as opposed to a dependency."""
    return bool(component.metadata.get(PROJECT_KEY))


def in_registry(component: Component) -> bool:
    """False for a package that must not be looked up by its name."""
    return not is_project(component) and not component.metadata.get(NO_REGISTRY_KEY)


def absolute_path(component: Component, path: Path) -> Path | None:
    """``path`` below the scanned folder. Never relative to the current folder."""
    if path.is_absolute():
        return path
    root = component.metadata.get("project_root")
    return Path(os.path.abspath(str(root))) / path if root else None


def license_files(component: Component, exclude: Sequence[str] = ()) -> list[Path]:
    """The files that may prove the license of ``component``."""
    path = _own_path(component)
    if path is None:
        return []
    if component.type is ComponentType.GENERIC and not is_project(component):
        return [path] if path.is_file() and not _is_excluded(component, path, exclude) else []
    folder = path if path.is_dir() else path.parent
    if component.type in _MODELS and not _is_model_folder(folder, is_file=path.is_file()):
        return []
    files = [item for item in _files(folder) if is_license_file(item) and not _is_excluded(component, item, exclude)]
    # A NOTICE file next to a license file holds credits, not a license.
    return [item for item in files if not is_notice_file(item)] or files


def readme_files(component: Component, exclude: Sequence[str] = ()) -> list[Path]:
    """The READMEs that can name more licenses or more terms for ``component``.

    A README belongs to the nearest folder above it that has a license file.
    """
    path = _own_path(component)
    if path is None:
        return []
    folder = path if path.is_dir() else path.parent
    if component.type in _MODELS:
        folders = [folder] if _is_model_folder(folder, is_file=path.is_file()) else []
    else:
        folders = [folder] if is_project(component) else _folders_without_a_license(folder)
    return [
        item
        for place in folders
        for item in _files(place)
        if item.name.upper().startswith("README") and not _is_excluded(component, item, exclude)
    ]


def relative_name(component: Component, path: Path) -> str:
    """``path`` as the report shows it, relative to the scanned folder where possible."""
    root = component.metadata.get("project_root")
    try:
        return path.relative_to(os.path.abspath(str(root))).as_posix() if root else str(path)
    except ValueError:
        return str(path)


def _own_path(component: Component) -> Path | None:
    """The file or folder that belongs to this component, or None."""
    # A model named by its Hub ID has no files here, only a reference in someone's code.
    if not component.path or component.metadata.get("source") == "hub_api":
        return None
    if component.type not in {*_MODELS, ComponentType.GENERIC} and not is_project(component):
        return None
    return absolute_path(component, Path(component.path))


def _files(folder: Path) -> list[Path]:
    try:
        return sorted(item for item in folder.iterdir() if item.is_file())
    except OSError:
        return []


def _is_model_folder(folder: Path, *, is_file: bool) -> bool:
    """True when the license in ``folder`` is the license of the model. In doubt, it is the license of some software."""
    files = _files(folder)
    names = {item.name.lower() for item in files}
    suffixes = {Path(name).suffix for name in names}
    if not _SOFTWARE_MANIFESTS.isdisjoint(names) or not _SOFTWARE_SUFFIXES.isdisjoint(suffixes):
        return False
    if is_file:
        # A single weight file says little, so everything next to it must belong to a model.
        others = [item for item in files if not is_license_file(item) and item.name.lower() not in _MODEL_FILES]
        return all(item.suffix.lower() in _MODEL_SUFFIXES for item in others) and not _has_code_below(folder)
    # A model with a config.json can have its own code. With code in a subfolder, only a README tells it from a program.
    return any(name.startswith("readme") for name in names) or not _has_code_below(folder)


def _has_code_below(folder: Path) -> bool:
    """True when a folder directly below ``folder`` holds source code, or cannot be read."""
    try:
        places = [item for item in folder.iterdir() if item.is_dir() and item.name != ".git"]
        return any(item.suffix.lower() in _SOURCE_SUFFIXES for place in places for item in place.iterdir())
    except OSError:
        return True


def _folders_without_a_license(top: Path) -> list[Path]:
    """``top`` and the folders below it, up to the next folder with its own license file."""
    found: list[Path] = []
    for current, folders, names in os.walk(top):
        place = Path(current)
        if place != top and any(is_license_file(place / name) for name in names):
            folders.clear()
            continue
        folders[:] = sorted(name for name in folders if name not in INSTALLED_PACKAGES and name != ".git")
        found.append(place)
    return found


def _is_excluded(component: Component, path: Path, exclude: Sequence[str]) -> bool:
    root = component.metadata.get("project_root")
    return is_excluded(path, Path(os.path.abspath(str(root))) if root else path.parent, exclude)
