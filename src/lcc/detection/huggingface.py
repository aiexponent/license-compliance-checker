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
Hugging Face Model Detector

Detects AI models from Hugging Face Hub in local repositories.
Looks for:
- config.json (model configuration)
- README.md (model card with license info)
- pytorch_model.bin / model.safetensors (model weights)
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

from lcc.detection.base import Detector
from lcc.models import Component, ComponentType

logger = logging.getLogger(__name__)

_WEIGHT_FILES = ("*.gguf", "*.onnx")
_MODEL_WEIGHTS = re.compile(
    r"pytorch_model(?:-.*)?\.bin|model(?:-.*)?\.safetensors|tf_model\.h5|flax_model\.msgpack|model\.ckpt"
)


class HuggingFaceDetector(Detector):
    """
    Detector for Hugging Face models.

    Identifies models downloaded from Hugging Face Hub by looking for:
    1. config.json - Model configuration
    2. README.md - Model card with metadata
    3. Model weight files (.bin, .safetensors, .h5, .ckpt)
    """

    def __init__(self) -> None:
        super().__init__(name="huggingface")

    def supports(self, path: Path) -> bool:
        """
        Check if directory contains a Hugging Face model.

        Args:
            path: Directory to check

        Returns:
            True if HF model files are present
        """
        return path.is_dir() and bool(self._model_folders(path) or self.find(path, *_WEIGHT_FILES))

    def _model_folders(self, root: Path) -> list[Path]:
        """The folders at any depth that hold a config.json and the weights that go with it."""
        weights = {path.parent for path in self.find(root, *_WEIGHT_FILES)}
        folders = []
        for config in self.find(root, "config.json"):
            folder = config.parent
            names = [item.name for item in folder.iterdir()]
            # A model repository can keep its ONNX or GGUF files in a subfolder. The name "config.json" alone says little.
            has_weights_below = any(folder == place or folder in place.parents for place in weights)
            if any(_MODEL_WEIGHTS.fullmatch(name) for name in names) or (has_weights_below and (folder == root or _is_model_config(config))):
                folders.append(folder)
        return folders

    def discover(self, path: Path) -> list[Component]:
        """
        Discover Hugging Face models in directory.

        Args:
            path: Directory to scan

        Returns:
            List of Component objects representing models
        """
        components: list[Component] = []
        for weights in self.find(path, *_WEIGHT_FILES):
            components.extend(self._discover_gguf(weights) if weights.suffix == ".gguf" else self._discover_onnx(weights))
        components.extend(self._discover_model(folder) for folder in self._model_folders(path))
        return components

    def _discover_model(self, path: Path) -> Component:
        """Create a Component for a folder with a config.json and weights."""
        # Parse config.json for model info
        config_file = path / "config.json"
        model_info = self._parse_config(config_file)

        # Parse README.md for license and metadata
        readme_file = path / "README.md"
        card_info = self._parse_model_card(readme_file)

        # Determine model name
        model_name = self._get_model_name(path, model_info, card_info)

        # Determine version (if available)
        version = model_info.get("transformers_version", "unknown")

        # Build metadata
        metadata = {
            "description": f"Hugging Face model: {model_name}",
            "model_type": model_info.get("model_type", "unknown"),
            "architecture": model_info.get("architectures", []),
            "framework": self._detect_framework(path),
        }

        # Add license from model card
        if card_info and card_info.get("license"):
            metadata["license_from_card"] = card_info["license"]

        # Add tags
        if card_info and card_info.get("tags"):
            metadata["tags"] = card_info["tags"]

        # Add datasets
        if card_info and card_info.get("datasets"):
            metadata["datasets"] = card_info["datasets"]

        # Add enhanced model card fields (regulatory/EU AI Act relevant)
        if card_info and card_info.get("training_data_sources"):
            metadata["training_data_sources"] = card_info["training_data_sources"]
        if card_info and card_info.get("training_data_description"):
            metadata["training_data_description"] = card_info["training_data_description"]
        if card_info and card_info.get("limitations"):
            metadata["limitations"] = card_info["limitations"]
        if card_info and card_info.get("evaluation_metrics"):
            metadata["evaluation_metrics"] = card_info["evaluation_metrics"]
        if card_info and card_info.get("intended_uses"):
            metadata["intended_uses"] = card_info["intended_uses"]
        if card_info and card_info.get("out_of_scope_uses"):
            metadata["out_of_scope_uses"] = card_info["out_of_scope_uses"]
        if card_info and card_info.get("environmental_impact"):
            metadata["environmental_impact"] = card_info["environmental_impact"]
        if card_info and card_info.get("use_restrictions"):
            metadata["use_restrictions"] = card_info["use_restrictions"]

        # Add repository URL if this looks like a cloned repo
        if (path / ".git").exists():
            metadata["repository_url"] = self._extract_git_url(path)

        return Component(
            type=ComponentType.AI_MODEL,
            name=model_name,
            version=version,
            namespace="huggingface",
            path=path,
            metadata=metadata,
        )

    def _parse_config(self, config_file: Path) -> dict:
        """The content of config.json. Empty when there is none or it cannot be read."""
        return (self.read_json(config_file) or {}) if config_file.exists() else {}

    def _parse_model_card(self, readme_file: Path) -> dict:
        """
        Parse README.md model card.

        Args:
            readme_file: Path to README.md

        Returns:
            Parsed model card info
        """
        if not readme_file.exists():
            return {}

        try:
            from lcc.ai.model_card_parser import parse_model_card
            card_info = parse_model_card(readme_file)
            if card_info:
                return card_info.to_dict()
        except Exception as error:
            self.report_problem(readme_file, f"the model card cannot be read ({error})")

        return {}

    def _get_model_name(self, path: Path, config: dict, card_info: dict) -> str:
        """
        Determine model name from various sources.

        Priority:
        1. Model card name
        2. Directory name (if looks like a HF repo path)
        3. Config architecture
        4. Default to directory name

        Args:
            path: Model directory
            config: Parsed config.json
            card_info: Parsed model card

        Returns:
            Model name
        """
        # Try model card
        if card_info and card_info.get("model_name"):
            return card_info["model_name"]

        # Try directory name (e.g., "bert-base-uncased")
        dir_name = path.name
        if "-" in dir_name or "_" in dir_name:
            return dir_name

        # Try architecture from config
        architectures = config.get("architectures", [])
        if architectures:
            return architectures[0]

        # Fall back to directory name
        return dir_name

    def _detect_framework(self, path: Path) -> str:
        """
        Detect ML framework used by model.

        Args:
            path: Model directory

        Returns:
            Framework name ("pytorch", "tensorflow", "jax", "unknown")
        """
        # Check for PyTorch files
        if (path / "pytorch_model.bin").exists() or list(path.glob("pytorch_model-*.bin")):
            return "pytorch"

        # Check for safetensors (can be PyTorch or others)
        if (path / "model.safetensors").exists() or list(path.glob("model-*.safetensors")):
            return "pytorch/safetensors"

        # Check for TensorFlow files
        if (path / "tf_model.h5").exists() or (path / "saved_model.pb").exists():
            return "tensorflow"

        # Check for JAX/Flax files
        if (path / "flax_model.msgpack").exists():
            return "jax/flax"

        # Check for ONNX
        if (path / "model.onnx").exists():
            return "onnx"

        return "unknown"

    def _extract_gguf_metadata(self, gguf_path: Path) -> dict:
        """Extract license and name from GGUF binary metadata (first 64KB scan)."""
        metadata: dict = {}
        try:
            with open(gguf_path, "rb") as f:
                header = f.read(65536)  # Read first 64KB

            # Verify GGUF magic
            if header[:4] != b"GGUF":
                return metadata

            # Extract model name from filename
            stem = gguf_path.stem
            metadata["filename"] = stem

            # Try to infer source repo from filename convention
            stem_lower = stem.lower()
            if "llama" in stem_lower:
                metadata["inferred_source"] = "meta-llama"
            elif "mistral" in stem_lower or "mixtral" in stem_lower:
                metadata["inferred_source"] = "mistralai"
            elif "qwen" in stem_lower:
                metadata["inferred_source"] = "Qwen"
            elif "gemma" in stem_lower:
                metadata["inferred_source"] = "google"
            elif "phi" in stem_lower:
                metadata["inferred_source"] = "microsoft"

            # Scan for license strings in the text portion
            text = header.decode("utf-8", errors="ignore")
            # Model-specific licenses are checked before generic SPDX ids, and
            # matched on whole words so a short id like "mit" is not detected
            # inside unrelated bytes such as "commit" or "limit".
            known_licenses = [
                "llama 3",
                "llama3",
                "llama 2",
                "llama2",
                "gemma",
                "mistral",
                "openrail",
                "rail",
                "non-commercial",
                "cc-by",
                "apache-2.0",
                "apache 2.0",
                "mit",
            ]
            text_lower = text.lower()
            for lic in known_licenses:
                if re.search(r"(?<![a-z0-9])" + re.escape(lic) + r"(?![a-z0-9])", text_lower):
                    metadata["detected_license_hint"] = lic
                    break

        except Exception as e:
            logger.warning("Failed to read GGUF metadata from %s: %s", gguf_path, e)
        return metadata

    def _discover_gguf(self, gguf_path: Path) -> list[Component]:
        """Create a Component for a GGUF model file."""
        meta = self._extract_gguf_metadata(gguf_path)
        name = meta.get("filename", gguf_path.stem)
        metadata: dict = {
            "description": f"GGUF model: {name}",
            "format": "gguf",
            "model_type": "gguf_model",
            "framework": "llama.cpp/ollama",
        }
        if "inferred_source" in meta:
            metadata["inferred_source"] = meta["inferred_source"]
        if "detected_license_hint" in meta:
            metadata["detected_license_hint"] = meta["detected_license_hint"]
        return [
            Component(
                type=ComponentType.AI_MODEL,
                name=name,
                version="unknown",
                namespace="gguf",
                path=gguf_path,
                metadata=metadata,
            )
        ]

    def _discover_onnx(self, onnx_path: Path) -> list[Component]:
        """Create a Component for an ONNX model file."""
        name = onnx_path.stem
        metadata: dict = {
            "description": f"ONNX model: {name}",
            "format": "onnx",
            "model_type": "onnx_model",
            "framework": "onnxruntime",
        }
        return [
            Component(
                type=ComponentType.AI_MODEL,
                name=name,
                version="unknown",
                namespace="onnx",
                path=onnx_path,
                metadata=metadata,
            )
        ]

    def _extract_git_url(self, path: Path) -> str:
        """
        Extract git remote URL from .git directory.

        Args:
            path: Repository path

        Returns:
            Git remote URL or empty string
        """
        try:
            git_config = path / ".git" / "config"
            if git_config.exists():
                content = git_config.read_text(encoding="utf-8")
                # Look for Hugging Face URL
                match = re.search(r'url\s*=\s*(https://huggingface\.co/[^\s]+)', content)
                if match:
                    return match.group(1)
        except Exception:
            pass

        return ""


def _is_model_config(path: Path) -> bool:
    """True for a config.json that describes a model, and not the settings of a program."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(data, dict) and bool(data.get("architectures") or data.get("model_type"))


class HuggingFaceReferenceDetector(Detector):
    """
    Detector for HuggingFace models referenced by Hub ID in source code.

    Scans Python (.py), YAML (.yaml, .yml), and JSON (.json) files for
    HuggingFace model ID references such as:
        AutoModel.from_pretrained("meta-llama/Llama-3.1-70B-Instruct")

    For each discovered model ID, queries the HuggingFace Hub API to
    retrieve license and metadata without requiring a local download.
    """

    _SOURCE_FILES = ("*.py", "*.yaml", "*.yml", "*.json")
    _SKIP_DIRS = {
        ".git", "__pycache__", ".tox", ".venv", "venv", "node_modules",
        ".mypy_cache", ".pytest_cache", "dist", "build", ".eggs",
    }

    def __init__(self, hf_token: str | None = None) -> None:
        super().__init__(name="huggingface-reference")
        self._hf_token = hf_token

    def supports(self, path: Path) -> bool:
        """Return True for any directory (we walk it to find source files)."""
        return path.is_dir()

    def discover(self, path: Path) -> list[Component]:
        """
        Walk source files under *path*, extract HF model ID references,
        fetch metadata from the Hub API, and return one Component per unique
        model ID found.

        Args:
            path: Project root directory to scan

        Returns:
            List of Component objects for each referenced HF model
        """
        from lcc.resolution.hf_hub_resolver import (
            extract_model_ids_from_source,
            fetch_model_info,
        )

        if not self.supports(path):
            return []

        # Collect all model IDs found across source files
        all_model_ids: set[str] = set()

        for source_file in self.find(path, *self._SOURCE_FILES, skip=self._SKIP_DIRS):
            # A link to nowhere holds no code.
            is_dangling = os.path.islink(source_file) and not os.path.exists(source_file)
            content = None if is_dangling else self.read_text(source_file, errors="replace")
            if content is None:
                continue

            ids = extract_model_ids_from_source(content)
            if ids:
                logger.debug("Found model IDs %s in %s", ids, source_file)
            all_model_ids.update(ids)

        offline = getattr(self.config, "offline", False)
        components: list[Component] = []
        for model_id in sorted(all_model_ids):
            info = None if offline else fetch_model_info(model_id, hf_token=self._hf_token)

            metadata: dict = {
                "description": f"HuggingFace model referenced by ID: {model_id}",
                "source": "hub_api",
            }

            if info is not None:
                if info.license:
                    metadata["license_from_card"] = info.license
                if info.datasets:
                    metadata["datasets"] = info.datasets
                if info.tags:
                    metadata["tags"] = info.tags
                if info.pipeline_tag:
                    metadata["pipeline_tag"] = info.pipeline_tag
                if info.use_restrictions:
                    metadata["use_restrictions"] = info.use_restrictions
            else:
                metadata["hub_api_available"] = False

            # model_id is "org/name"; split into namespace + name
            parts = model_id.split("/", 1)
            namespace = parts[0] if len(parts) == 2 else "huggingface"
            name = parts[1] if len(parts) == 2 else model_id

            component = Component(
                type=ComponentType.AI_MODEL,
                name=name,
                version="unknown",
                namespace=namespace,
                path=path,
                metadata=metadata,
            )
            components.append(component)

        return components
