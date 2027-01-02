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
ClearlyDefined resolver implementation.
"""

from __future__ import annotations

from collections.abc import Iterable

from lcc.cache import Cache
from lcc.config import LCCConfig
from lcc.models import Component, ComponentType, LicenseEvidence
from lcc.policy.expression import is_unresolved
from lcc.resolution.assets import in_registry
from lcc.resolution.base import Resolver
from lcc.resolution.registries import get_json


class ClearlyDefinedResolver(Resolver):
    """
    Fetches license information from ClearlyDefined API.
    """

    BASE_URL = "https://api.clearlydefined.io/definitions"

    def __init__(self, cache: Cache, config: LCCConfig) -> None:
        super().__init__(name="clearlydefined")
        self.cache = cache
        self.config = config

    def resolve(self, component: Component) -> Iterable[LicenseEvidence]:
        if getattr(self.config, "offline", False) or not in_registry(component):
            return []
        coordinate = self._build_coordinate(component)
        if not coordinate:
            return []

        cache_key = f"clearlydefined::{coordinate}"
        data = self.cache.get(cache_key)
        if data is None:
            data = self._fetch_definition(coordinate)
            self.cache.set(cache_key, data)

        if not data:
            return []

        confidence = self._extract_confidence(data)
        url = self._extract_source_url(data)
        return [
            LicenseEvidence(
                source="clearlydefined",
                license_expression=expression,
                confidence=confidence,
                raw_data=data,
                url=url,
            )
            for expression in self._license_expressions(data)
        ]

    def _fetch_definition(self, coordinate: str) -> dict:
        timeout = float(self.config.timeouts.get("clearlydefined", self.config.timeouts.get("default", 10.0)))
        return get_json(f"{self.BASE_URL}/{coordinate}", timeout)

    def _build_coordinate(self, component: Component) -> str | None:
        if component.version in (None, "", "*"):
            return None
        mapping = self._type_mapping(component)
        if not mapping:
            return None
        type_id, provider = mapping
        namespace = self._normalise_namespace(component, provider)
        version = component.version
        if component.type == ComponentType.GO and provider == "github":
            name = component.name.split("/")[-1]
        else:
            name = component.name
        return f"{type_id}/{provider}/{namespace}/{name}/{version}"

    def _type_mapping(self, component: Component) -> tuple[str, str] | None:
        if component.type == ComponentType.PYTHON:
            return ("pypi", "pypi")
        if component.type == ComponentType.JAVASCRIPT:
            return ("npm", "npmjs")
        if component.type == ComponentType.GO:
            if component.name.startswith("github.com/"):
                return ("golang", "github")
            return ("golang", "-")
        return None

    def _normalise_namespace(self, component: Component, provider: str) -> str:
        if provider == "github" and component.name.startswith("github.com/"):
            parts = component.name.split("/")
            namespace_parts = parts[1:-1] or ["-"]
            return "/".join(namespace_parts)
        if component.namespace:
            return component.namespace
        return "-"

    def _license_expressions(self, data: dict) -> list[str]:
        """The declared license, or else every license that was found in the files."""
        licensed = data.get("licensed") or {}
        declared = licensed.get("declared")
        declared = declared if isinstance(declared, str) and declared else None
        if declared and not is_unresolved(declared):
            return [declared]
        groups = [licensed, *(licensed.get("facets") or {}).values()]
        found = [(group.get("discovered") or {}).get("expressions") for group in groups if isinstance(group, dict)]
        expressions = [item for items in found if isinstance(items, list) for item in items if isinstance(item, str) and item]
        return list(dict.fromkeys(expressions)) or ([declared] if declared else [])

    def _extract_confidence(self, data: dict) -> float:
        scores = data.get("scores", {})
        legal_score = scores.get("legal")
        if isinstance(legal_score, (int, float)):
            return max(0.0, min(1.0, float(legal_score) / 100.0))
        return 0.7

    def _extract_source_url(self, data: dict) -> str | None:
        described = data.get("described", {})
        urls = described.get("urls", {})
        if isinstance(urls, dict):
            for key in ("registry", "license", "download"):
                value = urls.get(key)
                if isinstance(value, str):
                    return value
        return None
