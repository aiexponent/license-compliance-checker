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
Resolver that uses AI to detect licenses from file content.
"""

import logging
from collections.abc import Iterable

from lcc.ai.license_analyzer import LicenseAnalyzer
from lcc.ai.llm_client import LLMClient
from lcc.config import LCCConfig
from lcc.models import Component, LicenseEvidence
from lcc.resolution.assets import license_files, relative_name
from lcc.resolution.base import Resolver

logger = logging.getLogger(__name__)

_GUESS_CONFIDENCE = 0.4


class AIResolver(Resolver):
    """
    Resolver that uses LLMs to analyze file content for license information.
    """

    def __init__(self, config: LCCConfig) -> None:
        super().__init__(name="ai-llm")
        self.config = config
        self.client = LLMClient(config)
        self.analyzer = LicenseAnalyzer(self.client)

    def resolve(self, component: Component) -> Iterable[LicenseEvidence]:
        if not self.client.enabled:
            return

        for path in license_files(component, self.config.exclude_patterns):
            try:
                license_id = self.analyzer.analyze_file(path)
            except Exception as error:
                logger.error(f"AI resolution failed for {component.name}: {error}")
                component.metadata.setdefault("resolver_errors", []).append({"resolver": self.name, "error": str(error)})
                continue
            if license_id and license_id != "UNKNOWN":
                # An answer of a language model is a guess. It can add a denied license, but it never resolves one.
                yield LicenseEvidence(
                    source="ai-llm",
                    license_expression=license_id,
                    confidence=_GUESS_CONFIDENCE,
                    raw_data={"path": relative_name(component, path)},
                    url=None,
                )
