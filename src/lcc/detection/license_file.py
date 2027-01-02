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
Detector for standalone license files.
"""
from collections.abc import Sequence
from pathlib import Path

from lcc.config import LCCConfig
from lcc.detection.base import Detector
from lcc.models import Component, ComponentType
from lcc.utils.fs import LICENSE_FOLDER_TYPES, is_excluded, is_license_file, is_notice_file


class LicenseFileDetector(Detector):
    """
    Detects standalone license files (LICENSE, COPYING, etc.) as components.
    """

    def __init__(self, config: LCCConfig | None = None) -> None:
        super().__init__(name="license-file")
        self.config = config

    def supports(self, project_root: Path) -> bool:
        # We always run if it's a file or directory
        return project_root.exists()

    def discover(self, project_root: Path) -> Sequence[Component]:
        exclude = self.config.exclude_patterns if self.config else []
        if project_root.is_file():
            is_match = is_license_file(project_root) and not is_excluded(project_root, project_root.parent, exclude)
            return [self._create_component(project_root, project_root)] if is_match else []

        # Installed packages are not skipped. A license in node_modules is part of what the folder holds.
        files = self.find_matching(project_root, lambda name: is_license_file(Path(name)), skip={".git"})
        # A file such as LICENSES/MIT.txt is known by its folder.
        others = self.find_matching(project_root, lambda name: Path(name).suffix.lower() in LICENSE_FOLDER_TYPES or name[-1:].isdigit(), skip={".git"})
        files = sorted({*files, *filter(is_license_file, others)})
        # A NOTICE file next to a license file holds credits, not a license.
        licensed = {path.parent for path in files if not is_notice_file(path)}
        files = [path for path in files if not is_notice_file(path) or path.parent not in licensed]
        return [self._create_component(path, project_root) for path in files]

    def _create_component(self, path: Path, root: Path) -> Component:
        # A license file can be the scan target itself.
        folder = root if root != path else root.parent
        return Component(
            name=path.name,
            version="unknown",
            type=ComponentType.GENERIC,
            path=path.relative_to(folder),
            metadata={"project_root": str(folder)},
        )
