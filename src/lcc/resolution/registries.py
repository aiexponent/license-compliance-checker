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
Package registry resolvers for PyPI, npm, crates.io and others.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable
from urllib.parse import quote, urlsplit

import requests

from lcc.cache import Cache
from lcc.config import LCCConfig
from lcc.models import Component, ComponentType, LicenseEvidence
from lcc.policy.expression import is_unresolved
from lcc.resolution.assets import in_registry
from lcc.resolution.base import ResolutionError, Resolver
from lcc.resolution.filesystem import is_license
from lcc.resolution.license_text import identify

_CONFIDENCE = 0.6
# A license that LCC cannot identify in full. It can still name a denied one.
_TEXT_CONFIDENCE = 0.4
# Seconds before the second request.
_PAUSE = 1.0
# This host answers status 200 without any text for a package that it does not know.
_EMPTY_MEANS_NOT_FOUND = "api.clearlydefined.io"
# A license text in place of a name.
_TEXT_LENGTH = 200
# These classifiers do not say which license of a family it is. They add nothing to a license that does.
_GENERAL_CLASSIFIERS = {
    "BSD License": ("bsd-", "0bsd"),
    "Apache Software License": ("apache-",),
    "GNU General Public License (GPL)": ("gpl-",),
    "GNU Lesser General Public License (LGPL)": ("lgpl-",),
    "GNU Library or Lesser General Public License (LGPL)": ("lgpl-",),
    "GNU Affero General Public License": ("agpl-",),
    "Mozilla Public License (MPL)": ("mpl-",),
    "Python Software Foundation License": ("psf-", "python-"),
    "Artistic License": ("artistic-",),
    "Academic Free License (AFL)": ("afl-",),
    "Zope Public License": ("zpl-",),
}


class RegistryResolver(Resolver):
    """
    Generic resolver delegating to ecosystem specific handlers.
    """

    PYPI_URL = "https://pypi.org/pypi/{name}/{version}/json"
    PYPI_LATEST_URL = "https://pypi.org/pypi/{name}/json"
    NPM_LATEST_URL = "https://registry.npmjs.org/{name}/latest"
    NPM_VERSION_URL = "https://registry.npmjs.org/{name}/{version}"
    GOPROXY_INFO_URL = "https://proxy.golang.org/{module}/@v/{version}.info"

    def __init__(self, cache: Cache, config: LCCConfig) -> None:
        super().__init__(name="registry")
        self.cache = cache
        self.config = config

    def resolve(self, component: Component) -> Iterable[LicenseEvidence]:
        if getattr(self.config, "offline", False) or not in_registry(component):
            return []
        if component.type == ComponentType.PYTHON:
            return self._resolve_pypi(component)
        if component.type == ComponentType.JAVASCRIPT:
            return self._resolve_npm(component)
        if component.type == ComponentType.GO:
            return self._resolve_go(component)
        return []

    # ----------------------------
    # PyPI
    # ----------------------------

    def _resolve_pypi(self, component: Component) -> Iterable[LicenseEvidence]:
        name = component.name.replace("_", "-")
        version = component.version or "*"
        assumed_version: str | None = None
        if version == "*" or not version:
            url = self.PYPI_LATEST_URL.format(name=name)
        else:
            url = self.PYPI_URL.format(name=name, version=version)
        cache_key = f"pypi::{name}::{version}"
        data = self._fetch_json(cache_key, url, token=self.config.api_tokens.get("pypi"))
        if not data:
            return self._not_found(component, url)
        info = data.get("info") or {}
        if version in ("*", None):
            assumed_version = info.get("version")
        # Without a license the answer still says which version is the latest.
        licenses = self._pypi_licenses(info) or ["UNKNOWN"]
        return [
            LicenseEvidence(
                source="pypi",
                license_expression=expression,
                confidence=_TEXT_CONFIDENCE if _is_text(expression) and not is_license(expression) else _CONFIDENCE,
                raw_data={"assumed_version": assumed_version} if assumed_version else {},
                url=info.get("home_page"),
            )
            for expression in dict.fromkeys(licenses)
        ]

    def _pypi_licenses(self, info: dict) -> list[str]:
        """Every license in the metadata of a package.

        ``license_expression`` is the current field and replaces the other two.
        Without it, a classifier can name a license that ``license`` leaves out.
        """
        expression = info.get("license_expression")
        if isinstance(expression, str) and not is_unresolved(expression):
            return [expression.strip()]
        text = info.get("license")
        licenses: list[str] = []
        if isinstance(text, str) and not is_unresolved(text):
            identified = identify(text) if _is_text(text) else None
            licenses = [identified.expression, *identified.readings] if identified else [text.strip()]

        parts = [item.split("::") for item in info.get("classifiers") or [] if isinstance(item, str)]
        names = [item[-1].strip() for item in parts if item[0].strip() == "License"]
        named = [name.lower() for name in licenses] + [name.lower() for name in names]
        for name in names:
            general = _GENERAL_CLASSIFIERS.get(name)
            if general and any(other.startswith(general) for other in named):
                continue
            if name == "OSI Approved":
                # It does not say which license.
                licenses += [] if licenses or len(names) > 1 else ["UNKNOWN"]
            else:
                licenses.append("SSPL-1.0" if name == "Server Side Public License" else name)
        return licenses

    # ----------------------------
    # npm
    # ----------------------------

    def _resolve_npm(self, component: Component) -> Iterable[LicenseEvidence]:
        encoded_name = quote(component.name, safe="@")
        version = component.version or "*"
        # A cache entry of LCC 2.0.3 for "*" can have a shape without the license, so the latest version has its own key.
        if version == "*":
            url = self.NPM_LATEST_URL.format(name=encoded_name)
            cache_key = f"npm-latest::{component.name}"
        else:
            url = self.NPM_VERSION_URL.format(name=encoded_name, version=version)
            cache_key = f"npm::{component.name}::{version}"
        token = self.config.api_tokens.get("npm")
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = self._fetch_json(cache_key, url, headers=headers)
        if not data:
            return self._not_found(component, url)

        assumed_version = data.get("version") if version == "*" else None
        homepage = data.get("homepage")
        if version != "*" and not homepage and isinstance(data.get("dist"), dict):
            homepage = data["dist"].get("tarball")
        licenses = npm_licenses(data)
        return [
            LicenseEvidence(
                source="npm",
                # Without a license the answer still says which version is the latest.
                license_expression=all_of(licenses) or "UNKNOWN",
                # With one license that has no name, the others are not the whole answer.
                confidence=_TEXT_CONFIDENCE if "UNKNOWN" in licenses else _CONFIDENCE,
                raw_data={"assumed_version": assumed_version} if isinstance(assumed_version, str) else {},
                url=homepage,
            )
        ]

    # ----------------------------
    # Go modules
    # ----------------------------

    def _resolve_go(self, component: Component) -> Iterable[LicenseEvidence]:
        if component.version in (None, "", "*"):
            return []
        module = quote(component.name, safe="@:/")
        url = self.GOPROXY_INFO_URL.format(module=module, version=component.version)
        cache_key = f"goproxy::{component.name}::{component.version}"
        data = self._fetch_json(cache_key, url)
        if not data:
            return self._not_found(component, url)
        # Go proxy does not expose license data; return acknowledgement evidence with low confidence
        return [
            LicenseEvidence(
                source="goproxy",
                license_expression="UNKNOWN",
                confidence=0.1,
                raw_data=data,
                url=None,
            )
        ]

    # ----------------------------
    # Helpers
    # ----------------------------

    def _not_found(self, component: Component, url: str) -> list[LicenseEvidence]:
        """Say why the license is unknown. This is no error: the registry did answer."""
        component.metadata["lookup"] = f"not found in the registry ({urlsplit(url).netloc})"
        return []

    def _fetch_json(
        self,
        cache_key: str,
        url: str,
        headers: dict[str, str] | None = None,
        token: str | None = None,
    ) -> dict:
        cached = self.cache.get(cache_key)
        if cached is not None:
            return cached

        timeout = float(self.config.timeouts.get("registry", self.config.timeouts.get("default", 10.0)))
        request_headers = dict(headers or {})
        if token and "Authorization" not in request_headers:
            request_headers["Authorization"] = f"Bearer {token}"
        data = get_json(url, timeout, request_headers or None)
        self.cache.set(cache_key, data)
        return data


def get_json(url: str, timeout: float, headers: dict[str, str] | None = None) -> dict:
    """The JSON object at ``url``. Empty for a 404, and for the answer without any text that ClearlyDefined has for some packages.

    Any other answer is a ResolutionError, so it does not get into the cache.
    """
    host = urlsplit(url).netloc
    try:
        response = _get(url, timeout, headers)
    except requests.RequestException as error:
        raise ResolutionError(f"no answer from {host}: {type(error).__name__}") from error
    if response.status_code == 404:
        return {}
    if response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
        raise ResolutionError(f"the rate limit of {host} is used up. Set a token to get a higher one")
    if response.status_code >= 400:
        raise ResolutionError(f"{host} answered with status {response.status_code}")
    try:
        data = response.json()
    except ValueError:
        data = {} if host == _EMPTY_MEANS_NOT_FOUND and response.status_code == 200 and not response.content else None
    if not isinstance(data, dict):
        raise ResolutionError(f"the answer of {host} is not a JSON object")
    return data


def _get(url: str, timeout: float, headers: dict[str, str] | None) -> requests.Response:
    """One request, and a second one after a timeout or when the server is too busy."""
    try:
        response = requests.get(url, headers=headers, timeout=timeout)
        if response.status_code not in (502, 503):
            return response
    except requests.Timeout:
        pass
    time.sleep(_PAUSE)
    return requests.get(url, headers=headers, timeout=timeout)


def _is_text(value: str) -> bool:
    return len(value) > _TEXT_LENGTH or "\n" in value.strip()


def npm_licenses(data: dict) -> list[str]:
    """Every license that a ``package.json`` or an answer of the npm registry declares. ``UNKNOWN`` for one without a name."""
    main, others = (value if isinstance(value, list) else [value] for value in (data.get("license"), data.get("licenses")))
    found = [_license_name(entry) for entry in main if entry]
    # Old packages repeat the parts of "(MIT OR Apache-2.0)" as a list.
    named = set(re.split(r"[\s()]+", " ".join(found)))
    found += [name for entry in others if entry and (name := _license_name(entry)) not in named]
    return list(dict.fromkeys(found))


def all_of(licenses: list[str]) -> str | None:
    """One expression for a list of licenses. A list does not say that one of them is enough."""
    return licenses[0] if len(licenses) == 1 else " AND ".join(f"({item})" for item in licenses) or None


def _license_name(entry: object) -> str:
    name = (entry.get("type") or entry.get("name")) if isinstance(entry, dict) else entry
    return name.strip() if isinstance(name, str) and name.strip() else "UNKNOWN"
