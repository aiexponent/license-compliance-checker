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

"""License names as people write them, such as ``Mozilla Public License 2.0`` or ``MPLv2``.

``standard_name`` finds the SPDX ID for such a name. A name without a version,
such as ``BSD License``, gives the name of the family: ``bsd``. The names of the
GNU licenses are in ``expression``, because they also say "or later".
"""

from __future__ import annotations

import re
from functools import lru_cache

# How a long name starts, and how the SPDX ID starts. The version comes after it.
_LONG_NAMES = {
    "academic free": "afl",
    "apache software": "apache",
    "apple public source": "apsl",
    "asl": "apache",
    "blue oak model": "blueoak",
    "business source": "busl",
    "cea cnrs inria logiciel libre": "cecill",
    "common development and distribution": "cddl",
    "common public": "cpl",
    "community data permissive": "cdla-permissive",
    "community data sharing": "cdla-sharing",
    "eclipse public": "epl",
    "educational community": "ecl",
    "european union public": "eupl",
    "functional source": "fsl",
    "ibm public": "ipl",
    "microsoft public": "ms-pl",
    "microsoft reciprocal": "ms-rl",
    "mozilla public": "mpl",
    "mulan permissive software": "mulanpsl",
    "nasa open source": "nasa",
    "netscape public": "npl",
    "open data commons attribution": "odc-by",
    "open data commons open database": "odbl",
    "open database": "odbl",
    "open software": "osl",
    "python software foundation": "psf",
    "qt public": "qpl",
    "reciprocal public": "rpl",
    "server side public": "sspl",
    "sil open font": "ofl",
    "sun public": "spl",
    "universal permissive": "upl",
    "vovida software": "vsl",
    "zope public": "zpl",
}
# Names that do not follow that form, and short names that are easy to misread.
_WHOLE_NAMES = {
    "2-clause BSD": "bsd-2-clause",
    "3-clause BSD": "bsd-3-clause",
    "Aladdin Free Public": "aladdin",
    "Aladdin Free Public (AFPL)": "aladdin",
    "Attribution Assurance": "aal",
    "Boost": "bsl-1.0",
    "Boost 1.0": "bsl-1.0",
    "Boost Software": "bsl-1.0",
    "Boost Software 1.0": "bsl-1.0",
    "BSD 2": "bsd-2-clause",
    "BSD 3": "bsd-3-clause",
    "BSD 2-clause simplified": "bsd-2-clause",
    "BSD 3-clause new": "bsd-3-clause",
    "BSD 3-clause new or revised": "bsd-3-clause",
    "BSL 1.1": "busl-1.1",
    "CC0 1.0 Universal": "cc0-1.0",
    "CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "cc0-1.0",
    "CC0 1.0 Universal Public Domain Dedication": "cc0-1.0",
    "CeCILL-B Free Software": "cecill-b",
    "CeCILL-C Free Software": "cecill-c",
    "CMU": "mit-cmu",
    "Do What The Fuck You Want To Public": "wtfpl",
    "Eiffel Forum": "efl",
    "Expat": "mit",
    "Historical Permission Notice and Disclaimer": "hpnd",
    "ISC (ISCL)": "isc",
    "MIT No Attribution": "mit-0",
    "MIT/Expat": "mit",
    "MIT/X11": "mit",
    "Modified BSD": "bsd-3-clause",
    "Nethack General Public": "ngpl",
    "New BSD": "bsd-3-clause",
    "Nokia Open Source": "nokia",
    "Nokia Open Source (NOKOS)": "nokia",
    "Open Group Test Suite": "ogtsl",
    "Python (CNRI Python)": "cnri-python",
    "Revised BSD": "bsd-3-clause",
    "Ricoh Source Code Public": "rscpl",
    # There is only one version of it.
    "Server Side Public": "sspl-1.0",
    "Simplified BSD": "bsd-2-clause",
    "University of Illinois/NCSA Open Source": "ncsa",
    "X11/MIT": "mit",
    "Zero-Clause BSD": "0bsd",
    "zlib/libpng": "zlib",
}
_CREATIVE_COMMONS = (
    (r"^creative commons\b", "cc"),
    (r"^cc attribution\b", "cc by"),
    (r"\bnon ?commercial\b", "nc"),
    (r"\bshare ?alike\b", "sa"),
    (r"\bno ?deriv(?:ative)?s?(?: works)?\b", "nd"),
    (r"\b(?:international|unported|generic|public)\b", " "),
)
# license_expression calls these two SPDX licenses exceptions.
NOT_EXCEPTIONS = frozenset({"ecos-2.0", "mpl-2.0-no-copyleft-exception"})
GNU_FAMILIES = frozenset({"agpl", "gfdl", "gpl", "lgpl"})
# "BSL" is the Boost license for some people and the Business Source License for others.
_UNCLEAR_FAMILIES = frozenset({"bsl"})


def _plain(text: str) -> str:
    """Leave only the words and the version: ``Mozilla Public License, v. 2.0`` becomes ``mozilla public 2``."""
    text = re.sub(r"""[\s_,/()"'-]+""", " ", text.lower())
    text = re.sub(r"\b(?:the|licen[cs]e|agreement|version)\b", " ", text)
    text = re.sub(r"\bv(?:er)?\.? ?(?=\d)|(?<=[a-z])v?(?=\d)", " ", text)
    return " ".join(re.sub(r"(\d)(?:\.0)+(?![\d.])", r"\1", text).split())


@lru_cache(maxsize=1)
def known_licenses() -> dict[str, str]:
    """Every license ID that LCC knows, in lower case, with its usual spelling."""
    from license_expression import get_spdx_licensing

    from lcc.ai.dataset_licenses import DATASET_LICENSES
    from lcc.ai.licenses import AI_LICENSES

    names = {name: name for name in (*AI_LICENSES, *DATASET_LICENSES)}
    for key, symbol in get_spdx_licensing().known_symbols.items():
        if not getattr(symbol, "is_exception", False) or key.lower() in NOT_EXCEPTIONS:
            names.update({name.lower(): name for name in (*symbol.aliases, key)})
    # A bare "GPL" does not say which version, and "other" does not say which license.
    return {
        name: spelling
        for name, spelling in names.items()
        if not name.startswith("licenseref-") and name not in {"gpl", "other"}
    }


@lru_cache(maxsize=1)
def known_families() -> frozenset[str]:
    """Names without a version, such as ``bsd``, ``mpl`` and ``cc-by-nc``."""
    starts = (re.match(r"(.+?)-v?\d", name) for name in known_licenses())
    return frozenset({match[1] for match in starts if match} | GNU_FAMILIES | {"cc"}) - _UNCLEAR_FAMILIES


@lru_cache(maxsize=1)
def _index() -> dict[str, str]:
    return {
        **{_plain(name): name for name in known_families()},
        **{_plain(name): name for name in known_licenses()},
        **{_plain(name): license_id for name, license_id in _WHOLE_NAMES.items()},
    }


def _look_up(text: str) -> str | None:
    plain = _plain(text)
    if plain.startswith(("creative commons", "cc ")):
        for pattern, short in _CREATIVE_COMMONS:
            plain = re.sub(pattern, short, plain)
        plain = " ".join(plain.split())
    if plain in _index():
        return _index()[plain]
    for long, short in _LONG_NAMES.items():
        if plain == long or plain.startswith(f"{long} "):
            plain = f"{_plain(short)}{plain[len(long):]}"
            break
    return _index().get(plain)


@lru_cache(maxsize=4096)
def standard_name(text: str) -> str | None:
    """The SPDX ID, or the family, that the whole ``text`` names. None when it says anything else."""
    if len(text) > 200:
        return None
    name = _look_up(text)
    with_brackets = re.fullmatch(r"([^()]+)\(([^()]+)\)([^()]*)", text)
    if name or not with_brackets:
        return name
    # "Mozilla Public License 2.0 (MPL 2.0)" says the same thing twice.
    first, second = _look_up(with_brackets[1] + with_brackets[3]), _look_up(with_brackets[2])
    if first and second and (first.startswith(second) or second.startswith(first)):
        return max(first, second, key=len)
    return None


@lru_cache(maxsize=1)
def name_in_text() -> re.Pattern[str]:
    """Finds what may be a license name in a sentence. ``standard_name`` must confirm each find."""
    gap = r"[\s_/-]+"
    long_names = sorted(
        (gap.join(map(re.escape, _plain(name).split())) for name in (*_LONG_NAMES, *_WHOLE_NAMES) if " " in _plain(name)),
        key=len,
        reverse=True,
    )
    version = r"(?:[\s,(]*(?:version|v)?\.?\s*\d+(?:\.\d+)*)"
    licence = r"(?:\s+licen[cs]e)"
    return re.compile(
        rf"(?<![\w.-])(?:"
        rf"creative\s+commons(?:[\s-]+(?:attribution|non-?commercial|share-?alike|no-?deriv\w*))*{version}?"
        rf"|(?:{'|'.join(long_names)}){licence}?{version}?"
        rf"|cc[\s-]by(?:[\s-](?:nc|sa|nd))*{version}"
        rf"|bsd[\s-]\d(?:[\s-]clause)?|\d[\s-]clause\s+bsd"
        rf"|[a-z][\w.+-]*(?:{licence}{version}?|{version})"
        rf")(?![\w-])",
        re.IGNORECASE,
    )
