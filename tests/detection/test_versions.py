"""Small rules of the detectors that are easier to check one by one."""

from __future__ import annotations

from pathlib import Path

import pytest

from lcc.detection.go import GoDetector
from lcc.detection.gradle import GradleDetector
from lcc.detection.javascript import fits
from lcc.detection.ruby import RubyDetector
from lcc.detection.setup_py import SetupFile


@pytest.mark.parametrize(
    ("spec", "version"),
    [
        ("*", "1.2.3"),
        ("1.2.3", "1.2.3"),
        ("=1.2.3", "1.2.3"),
        ("^1.2.0", "1.9.0"),
        ("^0.2.3", "0.2.9"),
        ("^0.0.3", "0.0.3"),
        ("~1.2.3", "1.2.9"),
        ("~1", "1.9.0"),
        ("1.x", "1.9.0"),
        ("1", "1.0.0"),
        (">=1.0.0 <2.0.0", "1.5.0"),
        (">= 1.0", "3.0.0"),
        ("<=1.2", "1.2.9"),
        (">1.2", "1.3.0"),
        ("1.0.0 - 2.0.0", "2.0.0"),
        ("^2 || ^1", "1.0.0"),
        ("1.0.0-beta.1", "1.0.0-beta.1"),
    ],
)
def test_version_in_a_range(spec, version):
    assert fits(spec, version)


@pytest.mark.parametrize(
    ("spec", "version"),
    [
        ("1.2.3", "1.2.4"),
        ("^1.2.0", "2.0.0"),
        ("^1.2.0", "1.1.9"),
        ("^0.2.3", "0.3.0"),
        ("^0.0.3", "0.0.4"),
        ("~1.2.3", "1.3.0"),
        (">1.2", "1.2.9"),
        ("<1.2", "1.2.0"),
        ("1.0.0 - 2.0.0", "2.0.1"),
        ("^1.0.0", "1.1.0-beta.1"),
        ("next", "1.0.0"),
        ("^1 and more", "1.0.0"),
        ("^1", "*"),
        ("^1", "one"),
    ],
)
def test_version_outside_a_range_or_not_clear(spec, version):
    assert not fits(spec, version)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("setup(install_requires=['a', 'b'])", (["a", "b"], True)),
        ("x = ('a',)\nsetup(install_requires=x + ['b'])", (["a", "b"], True)),
        ("x = ['a']\nif y:\n    x += ['b']\nx.extend(['c'])\nsetup(install_requires=x)", (["a", "b", "c"], True)),
        ("k = {}\nk['install_requires'] = ['a']\nsetup(**k)", (["a"], True)),
        ("k = dict(install_requires=['a'])\nsetup(**k)", (["a"], True)),
        ("setup(install_requires='a\\nb')", (["a\nb"], True)),
        ("setup(name='x')", ([], True)),
        ("setup(install_requires=[f'a=={v}', 'b'])", (["b"], False)),
        ("setup(install_requires=read())", ([], False)),
        ("setup(install_requires=x)", ([], False)),
        ("setup(**read())", ([], False)),
        ("x = ['a']\nx.extend(read())\nsetup(install_requires=x)", (["a"], False)),
        ("x = x + ['a']\nsetup(install_requires=x)", (["a"], True)),
    ],
)
def test_setup_arguments(code, expected):
    assert SetupFile(code).argument("install_requires") == expected


GRADLE = """
dependencies {
  implementation "a:one:1", 'a:two:2'
  compile group: 'a', name: 'three', version: '3'
  implementation(group = "a", name = "four", version = "4")
  ksp("a:five:5")
  implementation platform('a:bom:6')
  implementation(kotlin("stdlib"))
  implementation project(':core')
}
"""


def test_ways_to_write_a_gradle_dependency(tmp_path):
    (tmp_path / "build.gradle").write_text(GRADLE)
    found = {(item.name, item.version) for item in GradleDetector().discover(tmp_path)}
    assert found == {
        ("a:one", "1"),
        ("a:two", "2"),
        ("a:three", "3"),
        ("a:four", "4"),
        ("a:five", "5"),
        ("a:bom", "6"),
        ("org.jetbrains.kotlin:kotlin-stdlib", "*"),
    }


def test_go_replace_and_workspace_blocks(tmp_path):
    (tmp_path / "tools").mkdir()
    (tmp_path / "go.mod").write_text(
        "module m\nrequire (\n a v1.0.0 // indirect\n b v1.0.0\n c v1.0.0\n)\nreplace b => ../b\nreplace (\n c v1.0.0 => d v2.0.0\n)\n"
    )
    (tmp_path / "go.work").write_text("use (\n  .\n  ./tools\n)\n")
    (tmp_path / "tools" / "go.mod").write_text("require t v1.0.0\n")
    found = {(item.name, item.version, item.metadata["is_direct"]) for item in GoDetector().discover(tmp_path)}
    assert found == {("a", "v1.0.0", False), ("b", "*", True), ("d", "v2.0.0", True), ("t", "v1.0.0", True)}


def test_ruby_gem_with_a_dot_or_a_bracket(tmp_path: Path):
    (tmp_path / "Gemfile").write_text("gem('one')\ngem 'two.three'\n")
    (tmp_path / "Gemfile.lock").write_text("GEM\n  specs:\n    one (1.0)\n    two.three (2.0)\n")
    assert {(item.name, item.version) for item in RubyDetector().discover(tmp_path)} == {("one", "1.0"), ("two.three", "2.0")}
