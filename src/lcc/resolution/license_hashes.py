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

"""Known license texts, as the number of their words and a SHA-256 of those words.

Made from the SPDX license list and from common copies of the same texts. The words
are in lower case and have no punctuation. ``license_text.word_digest`` makes the
hash. Each entry has the license, its first words, the number of words and the hash.
"""

from __future__ import annotations

Passage = tuple[str, str, int, str]

TEXTS: tuple[Passage, ...] = (
    ("Apache-2.0", "terms and conditions for use reproduction", 1395, "f7b06f5baf52e5612a4df71d5e2a6f84a13bdb265de458ed544d627c45a7c6bd"),
    ("Apache-2.0", "licensed under the apache license version", 84, "fabb2d6dda85c599b369184554a448eda9205c66971cc319c629d7a82f1c0569"),
    ("MPL-1.0", "definitions 1.1 contributor means each entity", 2833, "df1ba5342ff5d8873bb44a0aaf63203e679517c178035472916dbc3549682b76"),
    ("MPL-1.1", "definitions 1.0.1 commercial use means distribution", 3650, "d54e82905f4d7920b4cea03091b72a20f4aeeac81dce028d381b516fac4cebab"),
    ("MPL-2.0", "definitions 1.1 contributor means each individual", 2207, "8244a2b4cfe278acb1933a74d4cec87b41110245ceded10af2ec4dd6fb8e8008"),
    ("EPL-1.0", "the accompanying program is provided under", 1680, "3a97cf25614f34619c949a961a08c97b17334dfaee6e679f49b592c5b73d0202"),
    ("EPL-2.0", "the accompanying program is provided under", 2109, "2598ce1039404217a6655dacc3e18d6ae955218d551f169ff0262de0983758eb"),
    ("GPL-1.0", "preamble the license agreements of most", 1578, "55d7c639b22b098de404fea02583341cdd9d66cc7ef194455f24ec532e949aea"),
    ("GPL-2.0", "the licenses for most software are", 2435, "ec8e63ee08740cb59596e0ec168293eedb237c0856d2041d0524e6ec5ba5c77b"),
    ("GPL-3.0", "the gnu general public license is", 5155, "07e367040d9d9c85d41ff90868382a08473ad2e0cef6ec1ab98664bbec474324"),
    ("AGPL-3.0", "the gnu affero general public license", 5117, "24378cbbf7dd802f20c2219b87da0b79e3514d7a33eda2fae69281b7028f417b"),
    ("LGPL-2.0", "the licenses for most software are", 3768, "6ea1278a71dd7120548df0db3cc6d28958bb1c09aa2d2f11a7df413c331b09e6"),
    ("LGPL-2.1", "the licenses for most software are", 3958, "e8e94fddb41b12a74e33a4c42677d9603020a0f156fb01a1231150dcc60a6b50"),
    ("LGPL-3.0", "this version of the gnu lesser", 1184, "89fff776fc551453692feba0de471dbebf24527df2a9a594457bbcf4c15bf8fe"),
    ("SSPL-1.0", "definitions this license refers to server", 4704, "eaf1982804804e28900bc572df198f6ce3b9f314e87e41bcb25942be230cf73e"),
    ("BlueOak-1.0.0", "purpose this license gives everyone as", 245, "cce9394fcfe8166758ac3bae549ae689505ab53290a4dab4794a97d9ef126034"),
    ("MIT-0", "permission is hereby granted free of", 138, "a181c333030f65ebcf2eabeca3493225b6b03fce6907bdd3e59e7a8a37180fbd"),
    ("Zlib", "this software is provided as is", 130, "9ddc78a5797b5008d488969fd959f4281a97821e07ddc5d19ca9c163fdbeeb73"),
    ("BSL-1.0", "permission is hereby granted free of", 205, "4f4c9e65217414246c604405ee4900201bd9f230d226fa803a0b7a1f5775bf85"),
    ("WTFPL", "do what the fuck you want", 73, "dd055ba18fed92cf809a74556a3fb1e36016eccd987e795aa15053e1a95dd27d"),
    ("OFL-1.1", "preamble the goals of the open", 622, "4a85ca5e8dd92b243ad58afbbbe3beb1375036f63be5b7ccc545465192f42845"),
    ("Artistic-2.0", "everyone is permitted to copy and", 1350, "ca2f4fce6e0e2dbf04cc23dd72709852d989d75da280c26d23a5a40a55715dfd"),
    ("EUPL-1.2", "this european union public licence the", 2198, "86923eb0914f1966bfae9feefe0cb8474b463396e4c072936ad8c1b4069ab90a"),
    ("CDLA-Permissive-2.0", "this is the community data license", 355, "a02ea580fb71c9704fbb3fcd165b3d7d28df8b00836860d2941c9a1f783e3453"),
    ("ODbL-1.0", "the open database license odbl is", 3998, "09748b05ef9ef4c474de6cdc981185756968a9adb58b01133d0bc511cb6db688"),
    ("CC0-1.0", "statement of purpose the laws of", 985, "69f130f15c2d7a0c1e205174a46d3ee33f075bc2b1753d99b64e5d20bd7bbb3f"),
    ("Unlicense", "this is free and unencumbered software", 191, "e6e60d2037efe58841d698b341a609d8a738effceaadb12ac721e54f8e0bf7db"),
    ("CC-BY-4.0", "by exercising the licensed rights defined", 1967, "17203ef7d1d1c2799f250ab784383cede3f80715bf2ddae39320abba089def14"),
    ("CC-BY-NC-4.0", "by exercising the licensed rights defined", 2049, "d9838070afbc70297a9234767a6acc0d6f92b600e753fb695e430b89d7489af3"),
    ("CC-BY-NC-ND-4.0", "by exercising the licensed rights defined", 2016, "d1c9e8505c746d8bed0cea2c8e4313f62c69b9b6020334692bd253b010667028"),
    ("CC-BY-NC-SA-4.0", "by exercising the licensed rights defined", 2248, "7077ea776403e401af43035c68bff446f2d170d65f62aca196f8522af22d96cf"),
    ("CC-BY-ND-4.0", "by exercising the licensed rights defined", 1933, "cca3804d0f2742f7883836b9cd963274647f1e190f0d4dd2e76d50ce3a48fc6b"),
    ("CC-BY-SA-4.0", "by exercising the licensed rights defined", 2163, "0703e554fbaf6f63d70be83251612a33a4fee993caab894203f82bf02a54396b"),
    ("CC-BY-1.0", "the work as defined below is", 1569, "bfba94a10b7a8371541f9f66b9b645d2ce09487d5ea539d307ea2af16feac4e4"),
    ("CC-BY-NC-1.0", "the work as defined below is", 1652, "ef9530749d68e0335d4393362c1010ffa900c4558aad9df7e74bcbe19e0b748d"),
    ("CC-BY-NC-ND-1.0", "the work as defined below is", 1507, "159f73ad302c3f9fa364671a36107f644b670a7d2b9dbdfa29fdc347a35c7b46"),
    ("CC-BY-NC-SA-1.0", "the work as defined below is", 1830, "228256d0a4be2705b8856d1a9f02c21c7cbd9c84feefd9ba4622259d2be9c9d5"),
    ("CC-BY-ND-1.0", "the work as defined below is", 1424, "8388e891155dde46ba0cc55acd129ef243e1b8cd800d339ccb0ac9794d908d01"),
    ("CC-BY-SA-1.0", "the work as defined below is", 1747, "c5367ff48b02ffdc365395c3eea5d6b7d27d9a800d19175a47a80dfb748903ad"),
    ("CC-BY-2.0", "the work as defined below is", 1746, "ef6082d055e44e2c864ab9cb2e26595381c24cda310f629c098b94c4aae1cf81"),
    ("CC-BY-NC-2.0", "the work as defined below is", 1897, "82e711044838f75a5b0eb28f902647b67b381807f1bcfce4609bbaf8ae946a16"),
    ("CC-BY-NC-ND-2.0", "the work as defined below is", 1757, "549c4c58a6faa639f21232a79da363af57be3cfaffa2be47bfd6538f73b6f35f"),
    ("CC-BY-NC-SA-2.0", "the work as defined below is", 2142, "7f0b9622d57da999d73c3648b959a13e6f76f36abc7b1e3bb6a848b5960aeaf3"),
    ("CC-BY-ND-2.0", "the work as defined below is", 1606, "473b9253f9e9b10de8b49c9bac4f3b4ee088e806d484a95f17d97358f9f50066"),
    ("CC-BY-SA-2.0", "the work as defined below is", 1988, "8df881eeecb853d2c3e8759fff481f8f677ad5052efc441ecd9cf4feb3247ef0"),
    ("CC-BY-2.5", "the work as defined below is", 1780, "7f82a7a8de3cc5d5a3b3e6685f983232e08845b8b037e0269d09c60a6bb42d2e"),
    ("CC-BY-NC-2.5", "the work as defined below is", 1930, "1dee07bef0c27eda7c5099b370c14b305ce3159957e048dbf4529cd874d955f8"),
    ("CC-BY-NC-ND-2.5", "the work as defined below is", 1793, "68c91430d77ef7e7d9e8564dcadc691edfeff9da185fd6b437f3005226aa2e23"),
    ("CC-BY-NC-SA-2.5", "the work as defined below is", 2176, "c74be8000d7e409a6ebcfd54029e30d9c9ad08aa895b93a4e3ad6204970f2a0e"),
    ("CC-BY-ND-2.5", "the work as defined below is", 1642, "bb4e57fe2291f39ace27ed48595ee16e70094358346a87fc1adb70ace42435c5"),
    ("CC-BY-SA-2.5", "the work as defined below is", 2022, "afae30abbbb4a7341d2e90782f9c5f8f250782e91a22e47068b74e87373fab5e"),
    ("CC-BY-3.0", "the work as defined below is", 2701, "ce57f472665a75c46f97648c6f7ee694c6c6ce68bafd706539537c9cd042f708"),
    ("CC-BY-NC-3.0", "the work as defined below is", 2850, "c83d03a6cc52ff3659d23eb8bde68c420b08e883dddeadc1828aa78f524a299f"),
    ("CC-BY-NC-ND-3.0", "the work as defined below is", 2577, "96065e787d394832f96f285853fb573c9d32ceefd5752c1bf609c953839b1867"),
    ("CC-BY-NC-SA-3.0", "the work as defined below is", 3123, "456f27ec87c5e2e141eeff297c898aa19ee28300781f3a6de4ba887560f22d30"),
    ("CC-BY-ND-3.0", "the work as defined below is", 2431, "f10dd4620472241f4e3b1f44af452d87027849f316ce2d6416707db1e3224346"),
    ("CC-BY-SA-3.0", "the work as defined below is", 3106, "cb0c2703354383307dbd92a75fe2fd544b792f10a9a83d029f77a59a8ee52ec0"),
    ("GPL-2.0", "the licenses for most software are", 2439, "319945a6a33b358b909d3e79767c84e89ba45ef9638369ed7773fed55be79bcf"),
    ("GPL-2.0", "the licenses for most software are", 2435, "b83c6785a5449a5b09ec46fe73017cfdc3eddb0c6c021b4a5c0aa3a236f3e4f8"),
    ("GPL-2.0", "the licenses for most software are", 2439, "083ee1d2d32cdd104f7b7619298685452b8fee81c958bca4d1ff5faf77832159"),
)

# Notes that the publisher of a license puts before or after its text. They change nothing.
NOTES: tuple[Passage, ...] = (
    ("", "appendix how to apply the apache", 85, "5632e3d7e64b7ad9fd2c14ed0daabfa9c7898f31dba34ad57e6e20071cc5a43a"),
    ("", "licensed under the apache license version", 84, "fabb2d6dda85c599b369184554a448eda9205c66971cc319c629d7a82f1c0569"),
    ("", "everyone is permitted to copy and", 19, "aaf9385eedc0e8797f25532c8f623c05bba02ebe7b124aefa1352367290a485a"),
    ("", "this is the first released version", 29, "876c41785527c13017bbcbf2e9973a1b6e803258f7a478a49e5ba474a728de3c"),
    ("", "this is the first released version", 24, "07e74c009e009d0f22c5537dbc5d58b1d20bdd309b77d4c23ee02d6827fb30e0"),
    ("", "how to apply these terms to", 447, "9fa0f02f64cfb292a775417f327447a0ae779f3e3c743d0e2b49228bf1c0f0cc"),
    ("", "how to apply these terms to", 365, "89f8598c188b797911c460dc3ca9af2410595abf4856a17ef6d602636bbf7219"),
    ("", "how to apply these terms to", 421, "733a8102ec75305a1145ff738c082ec6769e6360bba897f8b87840ca8de6b807"),
    ("", "appendix how to apply these terms", 429, "fa29b6a5043a63262db605e46ec9474671f93a4af8eb7915f82f93c6e426770f"),
    ("", "how to apply these terms to", 339, "8be84244a41e23497c787e36663506052ea07249c38699e9f151575ee52da222"),
    ("", "how to apply these terms to", 339, "5ff9f87e8852e130aff68dd83804e72382432bbbb9ffa6966e9a1196265dde41"),
    ("", "for more information please refer to", 9, "c4483b51fd3bd4ea8e24e6e91bb69f8d41adc0fb49dc903eeae25d0d54071ffa"),
    ("", "creative commons corporation is not a", 72, "6306d25106a15ca126a9ad006950f3c3aaf90c8229437bfc7acb791aa3ae2c87"),
    ("", "using creative commons public licenses creative", 305, "f9e26791011e6bca1c790e1d45ad3a25aff354528058a1c3cd00106afe7b9f94"),
    ("", "exhibit a source code form license", 122, "4a05fccb0a603a1126014269e45a44c97e67e5e786f0fe1670dab925f535bfa6"),
    ("", "creative commons corporation creative commons is", 84, "3b89005621373a98bbe33a4021e5780d2316f672601a9cdbd5e5e1a87e530251"),
    ("", "creative commons corporation is not a", 53, "e90119e67bdca8ebfa39750f69034ad9e0eaf995793a094b03b1d360ed70a91e"),
    ("", "creative commons is not a party", 134, "c2e74296080eef877340f379767e670815f06bd411c1bc8f06f267a7ae77da97"),
    ("", "creative commons may be contacted at", 8, "34ec89367bd4d8b0fc89ac3b5ea26233a647948875355c8418f60fa06f252fa4"),
    ("", "creative commons may be contacted at", 9, "7b23523e6cfd8322686e63c0023fcd82691efd3573c66696eff563f6956486b4"),
    ("", "creative commons is not a party", 154, "50a83c2f6b488584cf84abb93e0d23f2f72410314f3d7facc8ee49046b3421cf"),
    ("", "creative commons is not a party", 161, "34eeb2c9887144246566e16f252579841a9a94f9d2dc2136852ad9f34896e273"),
    ("", "for the avoidance of doubt this", 15, "8beec19904efe9bee9bc7b718fdcf00797f18bac23e6cf9da6c7c4f2424ae896"),
    ("", "for the avoidance of doubt this", 15, "6494400aada9afb74794e1a699266785f2b482a4d48fc685d000f88922e3911d"),
    ("", "creative commons corporation is not a", 54, "4e095f530ed619301ff405cd817d72da2923c6b2ff23820e2bc9bca9397cf2b2"),
    ("", "using creative commons public licenses creative", 317, "72582a44848d00d60e11fb827acbd3c7819a2b3ef24bcf13005d6e3c506b22c5"),
    ("", "this file is automatically added by", 12, "f6048568126669147c3fa7ef1cd925835a7f3e11b89a47b2f869c0d5b2ceba09"),
    ("", "creative commons is not a party", 163, "2e6ec03d42f66aebeae65c9c3f2626ff042cacc94f54a3a0de05e69068c59ebe"),
    ("", "creative commons is not a party", 155, "82e53281357dd8de3400f71097e11d779a0588f7d1ee1516bf273115d6564561"),
    ("", "how to apply these terms to", 434, "81269aa04eda08d13ea4a7ee5bb3ba4d3a353e9381850bd30568496054383491"),
    ("", "how to apply these terms to", 340, "5b153216dee1b42d6469a837480916ac198a62863b2ba096f5895e823546aa7b"),
    ("", "how to apply these terms to", 340, "b52dbb9464ec26507a71c32b4e3a8b1fd92b2626e79e60dcd218bff783f551bd"),
    ("", "how to apply these terms to", 475, "f8aec01b45b52fa424c031b6af5edd25770ab3da0a98d5b6564d596a3807430d"),
    ("", "how to apply these terms to", 475, "de03526f26af4cea2f9c10af1e338dcc22fc1b777d4b3e55936eab7b99212391"),
    ("", "how to apply these terms to", 340, "9c0a4c0aceff294ca60d161f4d678e1e1e2ddc84f5caaf807ba2adb40f4f90d3"),
    ("", "how to apply these terms to", 329, "b1622670be8b03558eccd79eed32f999035ca82873163471e0efc628a444ea7b"),
    ("", "how to apply these terms to", 464, "8dafb24bee5070306e452c7f09758a0a0aa4e45e5030c41bf729bb5eeeea9bae"),
    ("", "how to apply these terms to", 475, "f858eb0a0b6d517293bc20f2f3373f3e5bece8182ce385ab4fd1c6cc0373386d"),
    ("", "but first please read http www", 13, "2a12cdfbbc1f0633a967a4ec04e3f25db229fbafa952ef9eb49863193acd59da"),
    ("", "but first please read http www", 13, "d3b7a720037fa257805b807b43b5a84cbeb08ec633a1da8cd6e4363f0ca11f4e"),
)
