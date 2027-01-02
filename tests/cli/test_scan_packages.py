"""Packages and versions, through the CLI. A package that LCC cannot read must leave a mark.

"A mark" is a listed package without a known license, or an entry in ``errors``.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
import requests

from lcc.detection import gradle
from tests.cli.test_scan_assets import MIT, World, npm_lock, world  # noqa: F401  (world is a fixture)


@pytest.fixture
def project(world: World) -> World:  # noqa: F811
    """A project with an MIT license. Every package that PyPI and npm are asked for is there, and is MIT."""
    world.write("LICENSE", MIT)
    answer = world.answer

    def generous(url: str, **options: Any) -> Any:
        known = answer(url, **options)
        if known.ok or not url.startswith(("https://pypi.org/", "https://registry.npmjs.org/")):
            return known
        known.status_code, known.ok = 200, True
        known._data = {"version": "9.9.9", "license": "MIT", "info": {"version": "9.9.9", "license_expression": "MIT"}}
        return known

    world.monkeypatch.setattr(requests, "get", generous)
    return world


def packages(result: Any) -> dict[tuple[str, str], str | None]:
    return {key: license for key, license in result.licenses.items() if key[0] != "LICENSE"}


# --- conda ----------------------------------------------------------------------


@pytest.mark.parametrize("name", ["environment.yml", "environment.yaml"])
def test_conda_package_does_not_get_the_license_of_a_pypi_package(project, name):
    project.write(name, "dependencies:\n  - python=3.11\n  - ffmpeg=6.0\n  - conda-forge::mysql=8.0.33\n  - gsl\n  - pip:\n    - rich==13.7.0\n")
    result = project.scan()
    assert packages(result) == {("ffmpeg", "*"): None, ("mysql", "8.0.33"): None, ("gsl", "*"): None, ("rich", "13.7.0"): "MIT"}
    assert project.requests and not [url for url in project.requests if "rich" not in url]
    assert (result.code, result.errors) == (2, [])


# --- npm --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("wanted", "versions"),
    [("6.6.6", ["1.0.0", "6.6.6"]), ("^6", ["1.0.0", "6.6.6"]), ("^1.0.0", ["1.0.0"]), ("1.0.0", ["1.0.0"])],
)
def test_first_lockfile_version_does_not_hide_the_stated_version(project, wanted, versions):
    project.publish("foo", "1.0.0", "MIT")
    project.publish("foo", "6.6.6", "AGPL-3.0-only")
    project.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"foo": wanted}})
    project.write("package-lock.json", {"lockfileVersion": 1, "dependencies": {"foo": {"version": "1.0.0"}}})
    result = project.scan()
    assert result.versions("foo") == versions
    assert result.code == (2 if "6.6.6" in versions else 0)


APP = {"name": "app", "version": "1.0.0", "license": "MIT"}


@pytest.mark.parametrize("new", [{}, {"": {**APP}}, {"": {**APP, "workspaces": ["a"]}, "a": {"version": "1.0.0"}}])
def test_old_table_of_a_package_lock_counts_when_the_new_one_is_empty(project, new):
    project.publish("foo", "6.6.6", "AGPL-3.0-only")
    project.write("package-lock.json", {"lockfileVersion": 2, "packages": new, "dependencies": {"foo": {"version": "6.6.6"}}})
    result = project.scan()
    assert packages(result)[("foo", "6.6.6")] == "AGPL-3.0-only"
    assert (result.code, result.errors) == (2, [])


def test_package_lock_without_any_entry_for_its_packages_is_an_error(project):
    project.write("package-lock.json", {"lockfileVersion": 3, "packages": {"": {**APP, "dependencies": {"foo": "^6"}}}})
    errors = project.scan().errors
    assert errors == [f"could not read {project.root / 'package-lock.json'}: it has no entry for \"foo\""]


@pytest.mark.parametrize("more", [{}, {"peerDependencies": {"foo": "^6", "bar": "^1"}}, {"devDependencies": {"foo": "^6"}}])
def test_package_lock_needs_no_entry_for_an_optional_peer(project, more):
    app = {**APP, "peerDependencies": {"foo": "^6"}, "peerDependenciesMeta": {"foo": {"optional": True}}, **more}
    project.write("package.json", app)
    project.write("package-lock.json", {"lockfileVersion": 3, "packages": {"": app}})
    result = project.scan()
    assert "foo" in {name for name, _ in packages(result)}
    assert ["it has no entry for" in error for error in result.errors] == ([True] if more else [])


def npm_entry(version: str, url: str) -> dict[str, Any]:
    return npm_lock({"": {**APP, "dependencies": {"foo": "^1"}}, "node_modules/foo": {"version": version, "resolved": url}})


@pytest.mark.parametrize(
    "spec",
    ["jsr:@me/foo@1", "HTTPS://host/foo.tgz", "foo.tgz", "foo-1.0.0.TAR.GZ", "C:/foo", "..\\foo", "me/x/y", "git@host:me/foo", "npm:@jsr/me__foo@1",
     "npm:other@1", "catalog:"],
)  # fmt: skip
def test_dependency_that_npm_does_not_have_is_not_looked_up(project, spec):
    project.write("package.json", {**APP, "dependencies": {"foo": spec}})
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("foo", "*"): None}
    assert project.requests == []
    assert (result.code, result.errors) == (2, [])


@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.com/corp/foo/-/archive/v6/foo-v6.tar.gz",
        "https://gitlab.com/corp/foo/-/package_files/1/download",
        "https://host/other/-/other-6.0.0.tgz",
        "https://npm.pkg.github.com/download/@me/foo/6.0.0/abc",
        "https://npm.jsr.io/~/11/@jsr/me__foo/6.0.0.tgz",
        "git+ssh://git@host/me/foo.git#abc",
    ],
)
def test_lockfile_entry_from_another_place_is_not_looked_up(project, url):
    project.write("package.json", {**APP, "dependencies": {"foo": "^1"}})
    project.write("package-lock.json", npm_entry("6.0.0", url))
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("foo", "*"): None}
    assert project.requests == []
    assert (result.code, result.errors) == (2, [])


OTHER_LOCKFILES = {
    "yarn 1": ("yarn.lock", '"foo@^1":\n  version "6.0.0"\n  resolved "https://gitlab.com/corp/foo/-/archive/v6/foo-v6.tar.gz"\n'),
    "yarn 4, private registry": (
        "yarn.lock",
        '__metadata:\n  version: 8\n\n"foo@npm:^1":\n  version: 6.0.0\n'
        '  resolution: "foo@npm:6.0.0::__archiveUrl=https%3A%2F%2Fnpm.pkg.github.com%2Fdownload%2Ffoo%2F6.0.0%2Fabc"\n',
    ),
    "pnpm, other address": (
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n        specifier: ^1\n        version: 6.0.0\n"
        "packages:\n  foo@6.0.0:\n    resolution: {integrity: sha512-a, tarball: https://gitlab.com/corp/foo/-/archive/v6/foo-v6.tar.gz}\n",
    ),
}


@pytest.mark.parametrize("case", OTHER_LOCKFILES)
def test_yarn_and_pnpm_entries_from_another_place_are_not_looked_up(project, case):
    project.write("package.json", {**APP, "dependencies": {"foo": "^1"}})
    project.write(*OTHER_LOCKFILES[case])
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("foo", "*"): None}
    assert project.requests == []
    assert (result.code, result.errors) == (2, [])


def test_jsr_package_in_a_pnpm_lockfile_is_not_looked_up(project):
    project.write("package.json", {**APP, "dependencies": {"foo": "jsr:@me/foo@1"}})
    project.write(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      foo:\n        specifier: jsr:@me/foo@1\n        version: '@jsr/me__foo@1.0.0'\n"
        "packages:\n  '@jsr/me__foo@1.0.0':\n    resolution: {integrity: sha512-a}\n",
    )
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("@jsr/me__foo", "*"): None}
    assert (result.code, project.requests) == (2, [])


@pytest.mark.parametrize(
    "url",
    ["https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "https://npm.corp.example/artifactory/api/npm/npm/foo/-/foo-1.0.0.tgz", ""],
)
def test_registry_and_its_copies_are_looked_up(project, url):
    project.write("package.json", {**APP, "dependencies": {"foo": "^1"}})
    project.write("package-lock.json", npm_entry("1.0.0", url))
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("foo", "1.0.0"): "MIT"}
    assert result.code == 0


# Packages that npm, Yarn and pnpm take in place of others, and packages for the settings of pnpm.
OVERRIDES = {
    "npm": ({"overrides": {"foo@^1": {".": "1.0.1", "agpl-thing": "1.0.0"}}}, ""),
    "npm alias": ({"overrides": {"foo": "npm:agpl-thing@1.0.0"}}, ""),
    "yarn": ({"resolutions": {"**/foo/agpl-thing": "1.0.0"}}, ""),
    "pnpm": ({"pnpm": {"overrides": {"foo@1>agpl-thing": "1.0.0"}}}, ""),
    "pnpm settings": ({}, "overrides:\n  agpl-thing@^1: 1.0.0\n"),
    "pnpm own packages": ({}, "configDependencies:\n  agpl-thing: 1.0.0+sha512-abc/de=\n"),
}


@pytest.mark.parametrize("case", OVERRIDES)
def test_package_that_replaces_another_one_is_listed(project, case):
    manifest, settings = OVERRIDES[case]
    project.publish("agpl-thing", "1.0.0", "AGPL-3.0-only")
    project.write("package.json", {**APP, **manifest, "dependencies": {"foo": "^1.0.0"}})
    if settings:
        project.write("pnpm-workspace.yaml", settings)
    result = project.scan()
    # LCC does not look up the package behind another name without a lockfile.
    expected = {("foo", "*"): None} if case == "npm alias" else {("agpl-thing", "1.0.0"): "AGPL-3.0-only"}
    assert expected.items() <= packages(result).items()
    assert (result.code, result.errors) == (2, [])


def test_overrides_are_not_listed_when_a_lockfile_has_their_result(project):
    project.write("package.json", {**APP, "dependencies": {"foo": "^1.0.0"}, "overrides": {"bar": "2.0.0", "foo": "1.0.0"}})
    project.write("package-lock.json", npm_lock({"": {"dependencies": {"foo": "^1.0.0"}}, "node_modules/foo": npm_entry("1.0.0", "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz")}))
    project.publish("foo", "1.0.0", "MIT")
    assert packages(project.scan()) == {("app", "1.0.0"): "MIT", ("foo", "1.0.0"): "MIT"}


@pytest.mark.parametrize("part", ["snapshots:\n  agpl-thing@1.0.0: {}", "importers:\n  .:\n    dependencies:\n      agpl-thing:\n        specifier: ^1\n        version: 1.0.0"])
def test_package_that_is_only_in_one_part_of_a_pnpm_lockfile_is_listed(project, part):
    project.publish("agpl-thing", "1.0.0", "AGPL-3.0-only")
    project.write("package.json", APP)
    project.write("pnpm-lock.yaml", f"lockfileVersion: '9.0'\npackages: {{}}\n{part}\n")
    result = project.scan()
    assert packages(result)[("agpl-thing", "1.0.0")] == "AGPL-3.0-only"
    assert result.code == 2


@pytest.mark.parametrize("name", ["pnpm-workspace.yaml", "package.json"])
def test_catalog_of_the_project_gives_the_range(project, name):
    project.publish("foo", "6.6.6", "AGPL-3.0-only")
    catalog = {"catalog": {"foo": "6.6.6", "bar": "jsr:@me/bar@1"}}
    project.write("package.json", {**APP, "dependencies": {"foo": "catalog:", "bar": "catalog:"}, **(catalog if name == "package.json" else {})})
    project.write("pnpm-workspace.yaml", "catalog:\n  foo: 6.6.6\n  bar: jsr:@me/bar@1\n" if name != "package.json" else "")
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("foo", "6.6.6"): "AGPL-3.0-only", ("bar", "*"): None}
    assert result.code == 2


ALIAS = {"vite": "npm:rolldown-vite@^7"}
ALIAS_LOCKFILES = {
    "npm 3": ("package-lock.json", '{"lockfileVersion": 3, "packages": {"": {"devDependencies": {"vite": "npm:rolldown-vite@^7"}}, '
              '"node_modules/vite": {"name": "rolldown-vite", "version": "7.1.0", "resolved": "https://registry.npmjs.org/rolldown-vite/-/rolldown-vite-7.1.0.tgz"}}}'),
    "npm 1": ("package-lock.json", '{"lockfileVersion": 1, "dependencies": {"vite": {"version": "npm:rolldown-vite@7.1.0", '
              '"resolved": "https://registry.npmjs.org/rolldown-vite/-/rolldown-vite-7.1.0.tgz"}}}'),
    "yarn 1": ("yarn.lock", '"vite@npm:rolldown-vite@^7":\n  version "7.1.0"\n  resolved "https://registry.yarnpkg.com/rolldown-vite/-/rolldown-vite-7.1.0.tgz#a"\n'),
    "yarn 4": ("yarn.lock", '__metadata:\n  version: 8\n\n"vite@npm:rolldown-vite@^7":\n  version: 7.1.0\n  resolution: "rolldown-vite@npm:7.1.0"\n'),
    "pnpm 9": ("pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    devDependencies:\n      vite:\n        specifier: npm:rolldown-vite@^7\n"
               "        version: rolldown-vite@7.1.0(x@1.0.0)\npackages:\n  rolldown-vite@7.1.0:\n    resolution: {integrity: sha512-a}\n"),
}  # fmt: skip


@pytest.mark.parametrize("case", ALIAS_LOCKFILES)
def test_lockfile_says_which_package_an_alias_is(project, case):
    project.write("package.json", {**APP, "devDependencies": ALIAS})
    project.write(*ALIAS_LOCKFILES[case])
    result = project.scan()
    assert packages(result) == {("app", "1.0.0"): "MIT", ("rolldown-vite", "7.1.0"): "MIT"}
    assert (result.code, result.errors) == (0, [])


@pytest.mark.parametrize(
    ("data", "code"),
    [
        ({"license": None, "licenses": [{"type": "MIT"}, {"url": "https://x/agpl"}]}, 2),
        ({"license": "MIT", "licenses": ["AGPL-3.0-only"]}, 2),
        ({"license": {"url": "https://x/agpl"}}, 2),
        ({"license": None, "licenses": [{"type": "MIT"}, {"type": "Apache-2.0"}]}, 0),
        ({"license": "(MIT OR GPL-3.0-only)", "licenses": [{"type": "MIT"}, {"type": "GPL-3.0-only"}]}, 0),
    ],
)
def test_every_license_entry_of_npm_counts(project, data, code):
    project.npm["foo/1.0.0"] = {"name": "foo", "version": "1.0.0", **data}
    project.write("package.json", {**APP, "dependencies": {"foo": "1.0.0"}})
    assert project.scan().code == code


# --- .NET, Go and Ruby in every folder ---------------------------------------------


NESTED = {
    "src/App.CSPROJ": '<Project><ItemGroup><PackageReference Include="AgplThing" Version="1.0" /></ItemGroup></Project>',
    "src/packages.App.config": '<packages><package id="AgplThing" version="1.0" /></packages>',
    "src/Packages.config": '<packages><package id="AgplThing" version="1.0" /></packages>',
    "src/App/App.csproj": '<Project><ItemGroup><PackageReference Include="AgplThing" Version="1.0" /></ItemGroup></Project>',
    "Directory.Build.props": '<Project><ItemGroup><PackageReference Include="AgplThing" Version="1.0" /></ItemGroup></Project>',
    "src/Directory.Build.targets": '<Project><ItemGroup><PackageReference Include="AgplThing" Version="1.0" /></ItemGroup></Project>',
    "build/common.props": '<Project><ItemGroup><PackageReference Include="A;AgplThing" Version="1.0" /></ItemGroup></Project>',
    "src/App/packages.config": '<packages><package id="AgplThing" version="1.0" /></packages>',
    "src/paket.dependencies": "source https://api.nuget.org/v3/index.json\nnuget AgplThing 1.0\n",
    "service/go.mod": "module m\nrequire AgplThing 1.0\n",
    "engine/Gemfile": "gem 'AgplThing', '1.0'\n",
    "engine/Gemfile.lock": "GEM\n  specs:\n    AgplThing (1.0)\n",
}


@pytest.mark.parametrize("name", NESTED)
def test_manifest_below_the_top_folder_is_read(project, name):
    project.write(name, NESTED[name])
    result = project.scan()
    assert packages(result)[("AgplThing", "1.0")] is None
    assert (result.code, result.errors, result.warnings) == (2, [], [])


def test_central_version_of_a_dotnet_package(project):
    project.write("Directory.Packages.props", '<Project><ItemGroup><PackageVersion Include="Lib" Version="2.0" /></ItemGroup></Project>')
    project.write("src/A/A.csproj", '<Project><ItemGroup><PackageReference Include="lib" /></ItemGroup></Project>')
    project.write("src/B/B.csproj", '<Project><ItemGroup><PackageReference Include="Lib" Version="6.6.6" /></ItemGroup></Project>')
    assert sorted(packages(project.scan())) == [("Lib", "2.0"), ("Lib", "6.6.6")]


def test_props_file_of_another_tool_is_no_error(project):
    project.write("config/app.props", "key = value\n")
    assert project.scan().errors == []


def test_empty_list_of_vendored_modules_does_not_hide_the_others(project):
    project.write("go.mod", "module a\nrequire example.com/agpl-thing v1.0.0\n")
    project.write("vendor/modules.txt", "")
    result = project.scan()
    assert (packages(result), result.code, result.errors) == ({("example.com/agpl-thing", "v1.0.0"): None}, 2, [])


def test_go_mod_file_with_another_name(project):
    project.write("tools.mod", "module a\nrequire example.com/agpl-thing v1.0.0\n")
    project.write("tools.sum", "")
    # A Fortran module has the same ending.
    project.write("solver.mod", b"\x1f\x8b\x00")
    result = project.scan()
    assert (packages(result), result.code, result.errors) == ({("example.com/agpl-thing", "v1.0.0"): None}, 2, [])


def test_go_module_in_another_folder_of_the_project(project):
    """A module that is replaced by a folder of the project is listed with the license file of that folder."""
    project.write("go.mod", "module m\nrequire (\n m/sub v0.0.0\n m/bare v0.0.0\n m/out v0.0.0\n)\nreplace m/sub => ./sub\nreplace m/bare => ./bare\nreplace m/out => ../out\n")
    project.write("sub/go.mod", "module m/sub\n")
    project.write("sub/LICENSE", MIT)
    project.write("bare/go.mod", "module m/bare\n")
    result = project.scan()
    assert packages(result) == {("m/sub", "*"): "MIT", ("m/bare", "*"): None, ("m/out", "*"): None}
    assert (result.code, project.requests) == (2, [])


def test_go_work_replaces_modules_and_names_missing_ones(project):
    project.write("go.work", "go 1.22\nuse (\n ./a\n ./gone\n ../outside\n)\nreplace lib => agpl.example/lib v6.6.6\n")
    project.write("a/go.mod", "module a\nrequire lib v1.0.0\n")
    result = project.scan(offline=True)
    assert packages(result) == {("agpl.example/lib", "v6.6.6"): None}
    assert ["./gone" in result.errors[0], "../outside" in result.errors[1]] == [True, True]


@pytest.mark.parametrize("folder", ["a" * 900, "a/" * 499, "a/" * 2000, "a\0b"])
@pytest.mark.parametrize(("name", "line", "other"), [("go.work", "use @", "go.mod"), ("Gemfile", "gemspec path: '@'", "gems.rb"), ("requirements.txt", "-r @", "Pipfile")])
def test_folder_that_cannot_exist_is_an_error_and_the_rest_is_read(project, name, line, other, folder):
    project.write(name, line.replace("@", folder) + "\n")
    project.write(other, {"go.mod": "module a\nrequire lib v1.0.0\n", "gems.rb": "gem 'lib', '1.0'\n", "Pipfile": "[packages]\nlib = '==1.0'\n"}[other])
    result = project.scan(offline=True)
    assert [component for component, _ in packages(result)] == ["lib"]
    assert result.errors and all(error.startswith(f"could not read {project.root / name}: ") for error in result.errors)


# --- A dependency with the name of the project ------------------------------------------


PNPM = "packages: ['packages/*']\n"
# Files of the project, the folder of the package "bad", the folder that needs it, and how.
FROM_THE_REGISTRY = {
    "no workspaces": ({}, ".", "ex", "^1.0.0"),
    "the same version": ({}, ".", "ex", "1.0.0"),
    "the package at the top": ({"package.json": {"workspaces": ["ex"]}}, ".", "ex", "^1.0.0"),
    "a folder outside the workspaces": ({"package.json": {**APP, "workspaces": ["packages/*"]}}, "other/bad", "packages/a", "^1.0.0"),
    "a folder that is left out": ({"package.json": {**APP, "workspaces": ["packages/**", "!packages/bad"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "a folder that is not in the braces": ({"package.json": {**APP, "workspaces": ["packages/{a,b}"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "a folder that the braces leave out": ({"package.json": {**APP, "workspaces": ["packages/*", "!packages/{b,bad}"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "too many braces": ({"package.json": {**APP, "workspaces": ["packages/*", "{a,b}" * 20]}}, "packages/bad", "packages/a", "^1.0.0"),
    "pnpm with the setting turned off": ({"package.json": APP, "pnpm-workspace.yaml": f"{PNPM}linkWorkspacePackages: false\n"}, "packages/bad", "packages/a", "^1.0.0"),
    "pnpm with its setting only in .npmrc": ({"package.json": APP, "pnpm-workspace.yaml": PNPM, ".npmrc": "a=b\nlink-workspace-packages = true\n"}, "packages/bad", "packages/a", "^1.0.0"),
    "a list that only Lerna has": ({"package.json": APP, "lerna.json": {"packages": ["packages/*"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "Lerna with an empty file": ({"package.json": APP, "lerna.json": ""}, "packages/bad", "packages/a", "^1.0.0"),
    "the package itself": ({"package.json": {**APP, "workspaces": ["packages/*"]}}, "packages/bad", "packages/bad", "^1.0.0"),
    "pnpm": ({"package.json": APP, "pnpm-workspace.yaml": PNPM}, "packages/bad", "packages/a", "^1.0.0"),
}
FROM_THE_PROJECT = {
    "workspaces": ({"package.json": {**APP, "workspaces": ["packages/*"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "workspaces of Yarn": ({"package.json": {**APP, "workspaces": {"packages": ["./packages/**"]}}}, "packages/x/bad", "packages/a", "^1.0.0"),
    "needed at the top": ({"package.json": {**APP, "workspaces": ["packages/*"], "dependencies": {"bad": "^1.0.0"}}}, "packages/bad", "packages/a", "^1.0.0"),
    "pnpm with its setting": ({"package.json": APP, "pnpm-workspace.yaml": f"{PNPM}linkWorkspacePackages: true\n"}, "packages/bad", "packages/a", "^1.0.0"),
    "pnpm with another setting in .npmrc": ({"package.json": APP, "pnpm-workspace.yaml": f"{PNPM}linkWorkspacePackages: true\n", ".npmrc": "link-workspace-packages=false\n"}, "packages/bad", "packages/a", "^1.0.0"),
    "braces": ({"package.json": {**APP, "workspaces": ["packages/{a,bad}"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "braces in braces": ({"package.json": {**APP, "workspaces": ["{libs,packages/{a,b{ad,}}}"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "workspaces beside Lerna": ({"package.json": {**APP, "workspaces": ["packages/*"]}, "lerna.json": {"packages": ["other/*"]}}, "packages/bad", "packages/a", "^1.0.0"),
    "workspace:": ({}, "packages/bad", "packages/a", "workspace:^"),
    "file:": ({}, ".", "ex", "file:.."),
    "link:": ({}, "lib", "ex", "link:../lib"),
    "lockfile": ({"package-lock.json": {"lockfileVersion": 3, "packages": {"": {}, "ex": {"dependencies": {"bad": "^1.0.0"}}, "node_modules/bad": {"resolved": "lib", "link": True}}}}, "lib", "ex", "^1.0.0"),
}  # fmt: skip


@pytest.mark.parametrize("case", [*FROM_THE_REGISTRY, *FROM_THE_PROJECT])
def test_npm_package_with_the_name_of_the_project(project, case):
    files, place, user, spec = {**FROM_THE_REGISTRY, **FROM_THE_PROJECT}[case]
    project.publish("bad", "1.0.0", "AGPL-3.0-only")
    for name, content in files.items():
        project.write(name, content)
    own = {"name": "bad", "version": "1.0.0", "license": "MIT"}
    if place == user:
        own["dependencies"] = {"bad": spec}
    else:
        project.write(f"{user}/package.json", {**APP, "name": "user", "dependencies": {"bad": spec}})
    project.write(f"{place}/package.json", {**files.get("package.json", {}), **own} if place == "." else own)
    result = project.scan()
    found = {item["resolved_license"] for item in result.findings if item["component"]["name"] == "bad"}
    assert found == ({"MIT", "AGPL-3.0-only"} if case in FROM_THE_REGISTRY else {"MIT"})
    assert (result.code, result.errors) == (2 if case in FROM_THE_REGISTRY else 0, [])


@pytest.mark.parametrize("wanted", ["2.0.0", "^2", ">=1.1 <3", "~2.0", "next"])
@pytest.mark.parametrize("case", ["workspaces", "workspaces of Yarn", "pnpm with its setting"])
def test_workspace_package_outside_the_wanted_range_is_looked_up(project, case, wanted):
    files, place, user, _ = FROM_THE_PROJECT[case]
    project.publish("bad", "2.0.0", "AGPL-3.0-only")
    for name, content in files.items():
        project.write(name, content)
    project.write(f"{place}/package.json", {"name": "bad", "version": "1.0.0", "license": "MIT"})
    project.write(f"{user}/package.json", {**APP, "name": "user", "dependencies": {"bad": wanted}})
    result = project.scan()
    found = {item["resolved_license"] for item in result.findings if item["component"]["name"] == "bad"}
    assert (found, result.code, result.errors) == ({"MIT", "AGPL-3.0-only"}, 2, [])


@pytest.mark.parametrize("name", ["requirements.txt", "examples/requirements.txt", "examples/pyproject.toml", "examples/environment.yml", "Pipfile"])
def test_python_list_that_gets_the_name_of_the_project_from_pypi(project, name):
    project.pypi["bad"] = {"info": {"version": "1.0", "license_expression": "AGPL-3.0-only"}}
    project.write("pyproject.toml", '[project]\nname = "bad"\nversion = "1.0"\n[project.optional-dependencies]\ntest = ["lib"]\nall = ["bad[test]"]\n')
    only_own = project.scan()
    assert ({key for key, _ in packages(only_own)}, only_own.code) == ({"lib"}, 0)

    texts = {"pyproject.toml": '[project]\nname = "example"\ndependencies = ["bad"]\n', "environment.yml": "dependencies:\n  - pip:\n    - bad\n", "Pipfile": "[packages]\nbad = '*'\n"}
    project.write(name, texts.get(name.rpartition("/")[2], "bad\n"))
    result = project.scan()
    assert packages(result)[("bad", "1.0")] == "AGPL-3.0-only"
    assert (result.code, result.errors) == (2, [])


@pytest.mark.parametrize("tag", ["module", "subproject"])
@pytest.mark.parametrize("module", ["core", "core/pom.xml", "${name}", ""])
def test_maven_project_of_another_build_is_not_a_module(project, module, tag):
    project.write("core/pom.xml", pom(LICENSED, "core"))
    modules = f"<properties><name>core</name></properties><profiles><profile><{tag}s><{tag}>{module}</{tag}></{tag}s></profile></profiles>" if module else ""
    project.write("pom.xml", pom(f"{LICENSED}{modules}<dependencies>{maven('core', '1.0')}</dependencies>"))
    result = project.scan()
    found = [item["resolved_license"] for item in result.findings if item["component"]["name"] == "me:core"]
    assert found == (["MIT"] if module else ["MIT", None])
    assert result.code == (0 if module else 2)


# --- Gradle --------------------------------------------------------------------------


GRADLE_FORMS = {
    '"implementation"("g.x:agpl:1")': ("g.x:agpl", "1"),
    "implementation(Deps.agplThing)": ("Deps.agplThing", "*"),
    'implementation(\n  group = "g.x",\n  name = "agpl",\n  version = "1",\n)': ("g.x:agpl", "1"),
    "implementation deps.agpl": ("deps.agpl", "*"),
    "implementation rootProject.ext.agpl": ("rootProject.ext.agpl", "*"),
    'add("implementation", "g.x:agpl:1")': ("g.x:agpl", "1"),
    "implementation(['g.x:agpl:1', 'g.x:b:1'])": ("g.x:agpl", "1"),
    "classpath 'g.x:agpl:1'": ("g.x:agpl", "1"),
    "developmentOnly 'g.x:agpl:1'": ("g.x:agpl", "1"),
    "shadow('g.x:agpl:1') { transitive = false }": ("g.x:agpl", "1"),
    "implementation files('libs/agpl.jar')": ("files('libs/agpl.jar')", "*"),
    "if (x) { api 'g.x:b:1' } else api 'g.x:agpl:1'": ("g.x:agpl", "1"),
}


@pytest.mark.parametrize("line", GRADLE_FORMS)
def test_gradle_dependency_is_listed(project, line):
    project.write("build.gradle", f"dependencies {{\n    {line}\n}}\n")
    result = project.scan()
    assert packages(result)[GRADLE_FORMS[line]] is None
    assert (result.code, result.errors) == (2, [])


@pytest.mark.parametrize(
    "line",
    ["implementation agpl", "implementation getAgpl()", 'implementation "g.x:" + agpl', "agpl.each { implementation it }", 'implementation("${deps["agpl"]}")',
     "addAgplThings()", "implementation(provider { 'g.x:agpl:1' })", 'when (x) { 1 -> api("g.x:agpl:1") }'],
)  # fmt: skip
def test_gradle_call_that_lcc_does_not_understand_is_an_error(project, line):
    project.write("app/build.gradle", f"// first line\ndependencies {{\n    {line}\n}}\n")
    result = project.scan()
    assert len(result.errors) == 1
    assert result.errors[0].startswith(f"could not read {project.root / 'app/build.gradle'}: line 3: ")


def test_gradle_lines_that_name_no_package(project):
    project.write(
        "build.gradle",
        "def lib = 'g:text:1'\n// implementation 'g:comment:1'\n/* dependencies { implementation x } */\nconfigurations { shadow }\n"
        "dependencies {\n  def version = '1'\n  implementation project(':core')\n  implementation(projects.core.api)\n  implementation gradleApi()\n"
        "  println 'hello'\n  components { all(Rule) }\n  modules { module('a:b') { replacedBy('c:d') } }\n}\n",
    )
    result = project.scan()
    assert (packages(result), result.errors, result.code) == ({}, [], 0)


# Each word that LCC ignores in some form, and other words of Gradle.
GRADLE_WORDS = sorted(
    gradle._RULES | {"constraints", "with", "run", "apply", "allprojects", "subprojects", "exclude", "because", "transitive", "logger", "return"}
)


@pytest.mark.parametrize("form", ["{}('g.x:agpl:1')", "{} 'g.x:agpl:1'", "{}('g.x:agpl:1') {{ transitive = false }}", "configurations.{}('g.x:agpl:1')", "'{}'('g.x:agpl:1')"])
@pytest.mark.parametrize("word", GRADLE_WORDS)
def test_gradle_dependency_is_not_hidden_by_the_name_of_its_configuration(project, word, form):
    line = form.format(word)
    project.write("build.gradle", f"dependencies {{\n    {line}\n}}\n")
    result = project.scan()
    # After "return" this is only a text.
    is_text = line == "return 'g.x:agpl:1'"
    assert packages(result) == ({} if is_text else {("g.x:agpl", "1"): None}) or result.errors


@pytest.mark.parametrize("word", GRADLE_WORDS)
def test_gradle_dependency_in_the_block_of_any_word_is_listed(project, word):
    project.write("build.gradle", f"dependencies {{\n    {word} {{\n        implementation('g.x:agpl:1')\n    }}\n}}\n")
    assert packages(project.scan()) == {("g.x:agpl", "1"): None}


@pytest.mark.parametrize(
    "line",
    [
        'configurations.compileOnly("g.x:agpl:1")',
        'configurations.compileOnly.get()("g.x:agpl:1")',
        'configurations.named("special")("g.x:agpl:1")',
        'configurations.getByName("special")("g.x:agpl:1")',
        'configurations["special"]("g.x:agpl:1")',
        "configurations.special(libs.agpl)",
        "configurations.named('special')(libs.agpl)",
        'configurations.all { withDependencies { add(project.dependencies.create("g.x:agpl:1")) } }',
        'components.withModule("g.x:b") { allVariants { withDependencies { add("g.x:agpl:1") } } }',
        'special("g.x:agpl:1") { artifacts.all { type = "jar" } }',
        'def added = special("g.x:agpl:1")',
        "if (x) api('g.x:b:1') else special('g.x:agpl:1')",
        "if (x) api 'g.x:b:1' else special 'g.x:agpl:1'",
        "return special('g.x:agpl:1')",
        "special 'g.x:b:1',\n    special('g.x:agpl:1')",
    ],
)
def test_gradle_form_is_listed_or_an_error(project, line):
    project.write("build.gradle", f"dependencies {{\n    {line}\n}}\n")
    result = project.scan()
    found = {name for name, _ in packages(result)}
    assert found & {"g.x:agpl", "libs.agpl"} or any("line 2: " in error for error in result.errors)


GRADLE_CONSTANTS = [
    'configurations.named("api").get()(Deps.agpl)',
    'configurations.getByName("api").invoke(Deps.agpl)',
    'configurations.getByName("api").dependencies.add(Deps.agpl)',
    "configurations.api.withDependencies { add(Deps.agpl) }",
    "configurations.all { withDependencies { it.add(Deps.agpl) } }",
    "val added = configurations.compileOnly(Deps.agpl)",
]


@pytest.mark.parametrize("line", [*GRADLE_CONSTANTS, "val added = implementation(Deps.agpl)"])
def test_gradle_constant_that_gets_to_a_configuration_in_another_way_is_an_error(project, line):
    project.write("build.gradle.kts", f"dependencies {{\n    {line}\n}}\n")
    errors = project.scan().errors
    assert [f"{project.root / 'build.gradle.kts'}: line 2: " in error for error in errors] == [True]


@pytest.mark.parametrize("line", GRADLE_CONSTANTS)
def test_gradle_constant_outside_a_dependencies_block_is_an_error(project, line):
    project.write("build.gradle.kts", f"// first line\n{line}\n")
    errors = project.scan().errors
    assert [f"{project.root / 'build.gradle.kts'}: line 2: " in error for error in errors] == [True]


@pytest.mark.parametrize(
    "line",
    [
        "configurations.api.get().dependencies.add(Deps.agpl)",
        'configurations.findByName("api")?.dependencies?.add(Deps.agpl)',
        "configurations.api.get() . dependencies . add (Deps.agpl)",
        "configurations.api\n    .get()\n    .dependencies\n    .add(\n        Deps.agpl\n    )",
        "configurations.api.get().getDependencies().add(Deps.agpl)",
        "configurations.api.get().dependencies.addLater(Deps.agpl)",
        "configurations.api.get().dependencies.addAllLater(Deps.agpl)",
        "configurations.api.get().dependencyConstraints.add(Deps.agpl)",
        'configurations.api.get().dependencies.addAll(project(":core"), Deps.agpl)',
        'configurations.api.get().dependencies.add(project(":core").agpl)',
        "configurations.archives.get().artifacts.add(x.y).dependencies.add(Deps.agpl)",
        'configurations.all { withDependencies { it.add(project(":core")); it.add(Deps.agpl) } }',
    ],
)
def test_gradle_constant_in_the_list_of_a_configuration_is_an_error(project, line):
    project.write("build.gradle.kts", f"// first line\n{line}\n")
    errors = project.scan().errors
    assert [f"{project.root / 'build.gradle.kts'}: line 2: " in error for error in errors] == [True]


@pytest.mark.parametrize(
    "line",
    [
        "configurations.archives.get().artifacts.add(x.y)",
        "configurations.apiElements.get().outgoing.artifacts.add(x.y)",
        'configurations.api.get().dependencies.add(project(":core"))',
        'configurations.all { withDependencies { it.add(project(":core")) } }',
    ],
)
def test_gradle_line_that_adds_no_package_to_a_configuration_is_no_error(project, line):
    project.write("build.gradle.kts", f"{line}\n")
    result = project.scan()
    assert (packages(result), result.errors, result.code) == ({}, [], 0)


def test_gradle_code_that_only_uses_a_configuration_is_no_error(project):
    lines = """val shade by configurations.creating { extendsFrom(configurations.api) }
    val places = configurations.runtimeClasspath.get().files
    val other = configurations.findByName(sourceSets.main.apiName)
    val version = rootProject.ext.version
    val core = implementation(project(":core"))
    configurations.named("a").get().extendsFrom(configurations.b.get())
    configurations.matching { it.name == "a" }.all { exclude(group = "g") }
    configurations.named("a").map { it.files(x.y) }
    val jars = configurations.resolvable("${sdk}Jar") { extendsFrom(configurations.dependencyScope("robolectric$sdk").get()) }
    configurations.all { withDependencies { removeIf { it.group == x.y } } }"""
    project.write("build.gradle.kts", f"dependencies {{\n    {lines}\n}}\n{lines}\n")
    result = project.scan()
    assert (packages(result), result.errors, result.code) == ({}, [], 0)


def test_gradle_rules_that_add_nothing_are_no_error(project):
    project.write(
        "build.gradle",
        """dependencies {
    apply plugin: 'java'
    println 'hello'
    logger.lifecycle('hello')
    components.all(MyRule)
    components.withModule('g:a', MyRule)
    components { withModule('g:a') { allVariants { attributes { attribute(x, y) } } } }
    modules { module('a:b') { replacedBy('c:d') } }
    attributesSchema { attribute(USAGE) }
    artifactTypes.getByName('jar') { attributes.attribute(minified, false) }
    registerTransform(Minify) { from.attribute(minified, false) }
    registerTransform<Minify> { to.attribute(minified, true) }
    configurations.all { exclude group: 'g', module: 'a' }
    configurations.create('special') { canBeResolved = true }
    configurations.special.extendsFrom(configurations.api)
}
""",
    )
    result = project.scan()
    assert (packages(result), result.errors, result.code) == ({}, [], 0)


@pytest.mark.parametrize("name", ["gradle/deps.gradle", "buildSrc/build.gradle.kts", "buildSrc/src/main/kotlin/java-conventions.gradle.kts"])
def test_other_gradle_files_are_read(project, name):
    project.write(name, 'dependencies {\n    implementation("g.x:agpl:1")\n}\n')
    result = project.scan()
    assert packages(result) == {("g.x:agpl", "1"): None}
    assert result.code == 2


def test_gradle_script_from_a_url_is_an_error(project):
    project.write("build.gradle", "apply from: 'gradle/deps.gradle'\napply from: 'https://example.com/deps.gradle'\n")
    errors = project.scan().errors
    assert len(errors) == 1
    assert "line 2: " in errors[0]


# --- Ruby ------------------------------------------------------------------------------


@pytest.mark.parametrize("call", ["add_dependency", "add_runtime_dependency", "add_development_dependency"])
@pytest.mark.parametrize("gemfile", ["source 'https://rubygems.org'\ngemspec\n", None])
def test_dependencies_of_a_gemspec_are_listed(project, call, gemfile):
    project.write("my.gemspec", f"Gem::Specification.new do |s|\n  s.name = 'my'\n  s.{call} 'agpl-thing', '~> 1.0'\n  s.{call}(%q<other>.freeze, ['= 2.0'])\nend\n")
    if gemfile:
        project.write("Gemfile", gemfile)
    result = project.scan()
    assert packages(result) == {("agpl-thing", "*"): None, ("other", "*"): None}
    assert (result.code, result.errors) == (2, [])


@pytest.mark.parametrize(
    "line",
    ["gemspec", "gemspec path: 'missing'", "eval_gemfile 'other.rb'", "%w[agpl-thing other].each { |name| gem name }", "gem \"agpl-#{kind}\"", "gem 'agpl-' + kind", "send(:gem, 'agpl-thing')"],
)
def test_line_of_a_gemfile_that_lcc_does_not_understand_is_an_error(project, line):
    project.write("Gemfile", f"source 'https://gem.example.com'\n{line}\n")
    result = project.scan()
    assert len(result.errors) == 1
    assert result.errors[0].startswith(f"could not read {project.root / 'Gemfile'}: line 2: ")


@pytest.mark.parametrize("name", ["gems.rb", "gemfiles/rails7.gemfile", "gemfile"])
def test_other_names_of_a_gemfile_are_read(project, name):
    project.write(name, "gem 'one'; gem 'agpl-thing', '1.0' # gem 'comment'\ngem('two',\n  '2.0')\n")
    assert sorted(packages(project.scan())) == [("agpl-thing", "1.0"), ("one", "*"), ("two", "2.0")]


def test_locked_gem_does_not_hide_the_stated_version(project):
    project.write("Gemfile", "gem 'foo', '6.6.6'\ngem 'bar', '~> 1.0'\n")
    project.write("Gemfile.lock", "GEM\n  specs:\n    bar (1.2.0)\n    foo (1.0.0)\n")
    assert sorted(packages(project.scan())) == [("bar", "1.2.0"), ("foo", "1.0.0"), ("foo", "6.6.6")]


# --- setup.py ----------------------------------------------------------------------------


READ_SETUPS = {
    "update": "kw = {}\nkw.update(install_requires=['agpl-thing'])\nsetup(**kw)",
    "map in a map": "common = {'install_requires': ['agpl-thing']}\nsetup(**{**common, 'name': 'x'})",
    "map in dict()": "common = dict(install_requires=['agpl-thing'])\nsetup(**dict(common, name='x'))",
    "append to an entry": "extras = {'a': []}\nextras['a'].append('agpl-thing')\nsetup(extras_require=extras)",
    "append to a keyword": "kw = {'install_requires': []}\nkw['install_requires'].append('agpl-thing')\nsetup(**kw)",
    "another name for setup": "from setuptools import setup as s\ns(install_requires=['agpl-thing'])",
    "another name for the list": "a = []\nb = a\nb.append('agpl-thing')\nsetup(install_requires=a)",
    "tests_require": "setup(tests_require=['agpl-thing'])",
}


@pytest.mark.parametrize("case", READ_SETUPS)
def test_setup_py_list_is_read(project, case):
    project.pypi["agpl-thing"] = {"info": {"version": "1.0", "license_expression": "AGPL-3.0-only"}}
    project.write("setup.py", f"from setuptools import setup\n{READ_SETUPS[case]}\n")
    result = project.scan()
    assert packages(result) == {("agpl-thing", "1.0"): "AGPL-3.0-only"}
    assert (result.code, result.errors) == (2, [])


def test_long_chains_of_lists_in_a_setup_py_are_read(project):
    steps = "a0 = ['one']\n" + "".join(f"a{i} = a{i - 1} + a{i - 1}\n" for i in range(1, 3000))
    project.write("setup.py", f"from setuptools import setup\n{steps}b = a2999 + ['two']\na0 += b\nsetup(install_requires=b, tests_require=a5)\n")
    result = project.scan(offline=True)
    assert ({name for name, _ in packages(result)}, result.errors) == ({"one", "two"}, [])


UNREAD_SETUPS = {
    "setdefault": "kw = {}\nkw.setdefault('install_requires', []).append('agpl-thing')\nsetup(**kw)",
    "changed by a function": "reqs = []\nadd_requirements(reqs)\nsetup(install_requires=reqs)",
    "changed through a part": "kw = {'install_requires': []}\nreqs = kw['install_requires']\nreqs.append('agpl-thing')\nsetup(**kw)",
    "two values at once": "reqs = []\nreqs, other = read()\nsetup(install_requires=reqs)",
    "map from a function": "kw = {'name': 'x'}\nkw.update(read())\nsetup(**kw)",
    "no call of setup": "import runpy\nrunpy.run_path('build/real_setup.py')",
}


@pytest.mark.parametrize("case", UNREAD_SETUPS)
def test_setup_py_list_that_lcc_does_not_follow_is_an_error(project, case):
    project.write("setup.py", f"from setuptools import setup\n{UNREAD_SETUPS[case]}\n")
    result = project.scan()
    assert result.errors
    assert all(error.startswith(f"could not read {project.root / 'setup.py'}: ") for error in result.errors)


def test_module_with_the_name_setup_is_no_error(project):
    project.write("app/__init__.py", "")
    project.write("app/setup.py", "def prepare():\n    return 1\n")
    assert project.scan().errors == []


# --- Other lists ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["requirements_dev.txt", "dev-requirements.txt", "requirements.in", "requirements-dev.in", "requirements/linux/base.txt", "Requirements.txt"],
)
def test_other_names_of_a_requirements_file_are_read(project, name):
    project.pypi["agpl-thing/1.0"] = {"info": {"version": "1.0", "license_expression": "AGPL-3.0-only"}}
    project.write(name, "agpl-thing==1.0\n")
    result = project.scan()
    assert packages(result) == {("agpl-thing", "1.0"): "AGPL-3.0-only"}
    assert result.code == 2


def test_npm_shrinkwrap_is_read(project):
    project.publish("agpl-thing", "1.0.0", "AGPL-3.0-only")
    project.write("package.json", APP)
    project.write("npm-shrinkwrap.json", npm_lock({"node_modules/agpl-thing": {"version": "1.0.0"}}))
    result = project.scan()
    assert ("agpl-thing", "1.0.0") in result.licenses
    assert result.code == 2


@pytest.mark.parametrize(
    "table",
    ['[tool.uv]\ndev-dependencies = ["agpl-thing"]\n', '[tool.pdm.dev-dependencies]\ntest = ["agpl-thing"]\n',
     '[tool.hatch.envs.test]\nextra-dependencies = ["agpl-thing"]\n', '[dependency-groups]\ntest = ["agpl-thing"]\n'],
)  # fmt: skip
def test_lists_for_development_are_read(project, table):
    project.write("pyproject.toml", f'[project]\nname = "x"\nversion = "1"\n{table}')
    assert packages(project.scan()) == {("agpl-thing", "9.9.9"): "MIT"}


# The list that LCC does not read, and another list beside it that LCC does read.
UNREAD_LISTS = {
    "uv.lock": ("pyproject.toml", '[project]\nname = "x"\ndependencies = ["lib"]\n'),
    "pdm.lock": ("requirements.txt", "lib\n"),
    "Pipfile.lock": ("Pipfile", '[packages]\nlib = "*"\n'),
    "pixi.toml": ("requirements.txt", "lib\n"),
    "bun.lock": ("package.json", '{"name": "x", "version": "1.0.0", "license": "MIT"}'),
    "bun.lockb": ("package.json", '{"name": "x", "version": "1.0.0", "license": "MIT"}'),
    "deno.json": ("package.json", '{"name": "x", "version": "1.0.0", "license": "MIT"}'),
    "deno.jsonc": ("package.json", '{"name": "x", "version": "1.0.0", "license": "MIT"}'),
    "deno.lock": ("package.json", '{"name": "x", "version": "1.0.0", "license": "MIT"}'),
    "packages.lock.json": ("app.csproj", '<Project><ItemGroup><PackageReference Include="Lib" Version="1" /></ItemGroup></Project>'),
    "Gopkg.lock": ("go.mod", "module m\n"),
}


@pytest.mark.parametrize("name", UNREAD_LISTS)
def test_list_that_lcc_does_not_read_is_named(project, name):
    project.write(f"sub/{name}", "{}")
    alone = project.scan()
    assert len(alone.errors) == 1
    assert alone.errors[0].startswith(f"could not read {project.root / 'sub' / name}: ")
    assert alone.warnings == []
    assert project.scan("--exclude", name).errors == []

    other, content = UNREAD_LISTS[name]
    project.write(f"sub/{other}", content)
    beside = project.scan()
    assert beside.errors == []
    assert len(beside.warnings) == 1
    assert f"sub/{name}" in beside.warnings[0]


CONFIGS = {
    "list": "[options]\ninstall_requires =\n    agpl-thing>=1  # a comment\n    # lib==9\n",
    "one line": "[options]\ninstall_requires = agpl-thing\n",
    "one line with a marker": "[options]\ninstall_requires = agpl-thing; python_version >= '3'\n",
    "one line with two": "[options]\ninstall_requires = agpl-thing; agpl-thing>=1\n",
    "old spelling": "[options]\ninstall-requires = agpl-thing\n",
    "extras": "[options.extras_require]\ndocs =\n    agpl-thing\n",
    "tests_require": "[options]\ntests_require = agpl-thing\n",
    "file": "[options]\ninstall_requires = file: deps.in\n",
}


@pytest.mark.parametrize("case", CONFIGS)
def test_setup_cfg_list_is_read(project, case):
    project.pypi["agpl-thing"] = {"info": {"version": "1.0", "license_expression": "AGPL-3.0-only"}}
    project.write("setup.cfg", f"[metadata]\nname = app\n{CONFIGS[case]}")
    project.write("setup.py", "from setuptools import setup\nsetup()\n")
    project.write("deps.in", "agpl-thing\n")
    result = project.scan()
    assert packages(result) == {("agpl-thing", "1.0"): "AGPL-3.0-only"}
    assert (result.code, result.errors, result.warnings) == (2, [], [])


@pytest.mark.parametrize(
    "text", ["install_requires = attr: app.NEEDS", "install_requires = file: missing.txt", "install_requires = file:", "install_requires =\n    %(needs)s"]
)
def test_setup_cfg_list_that_lcc_cannot_follow_is_an_error(project, text):
    project.write("setup.cfg", f"[options]\n{text}\n")
    result = project.scan()
    assert len(result.errors) == 1
    assert result.errors[0].startswith(f"could not read {project.root / 'setup.cfg'}: ")


def test_setup_cfg_is_the_list_that_pyproject_calls_dynamic(project):
    project.write("pyproject.toml", '[project]\nname = "app"\ndynamic = ["dependencies"]\n')
    project.write("setup.cfg", "[options]\ninstall_requires =\n    lib==1.0\n")
    result = project.scan()
    assert (list(packages(result)), result.errors, result.warnings) == ([("lib", "1.0")], [], [])


# A list of an ecosystem that LCC does not support, and its content.
UNSUPPORTED = {
    "composer.json": '{"require-dev": {"agpl/thing": "^1"}}',
    "vcpkg.json": '{"features": {"x": {"dependencies": ["agpl-thing"]}}}',
    "dub.json": '{"dependencies": {"agpl-thing": "1.0.0"}}',
    "Package.swift": 'let package = Package(name: "a", dependencies: [\n  .package(url: "https://host/agpl-thing", from: "1.0.0")])',
    # LCC cannot tell what is in these.
    **dict.fromkeys(["broken/composer.json", "broken/vcpkg.json", "broken/dub.json"], '{"name": '),
    **dict.fromkeys(["composer.lock", "renv.lock", ".config/dotnet-tools.json"], "{}"),
    **dict.fromkeys(["Podfile", "Podfile.lock", "pubspec.yaml", "Package.resolved", "Cartfile", "mix.exs", "mix.lock"], "x"),
    **dict.fromkeys(["rebar.config", "app.cabal", "stack.yaml", "cpanfile", "conanfile.txt", "conanfile.py", "flake.nix"], "x"),
    **dict.fromkeys(["project.clj", "build.sbt"], "x"),
    "DESCRIPTION": "Package: thing\nVersion: 1.0\nImports: agpl.thing\n",
    "chart/Chart.yaml": "name: a\ndependencies:\n  - name: agpl-thing\n",
    "recipe/meta.yaml": "package:\n  name: a\nrequirements:\n  run:\n    - agpl-thing\n",
    "Project.toml": "name = 'A'\n[deps]\nAgplThing = 'id'\n",
    "Manifest.toml": "manifest_format = '2.0'\n",
    "tools.mod": "module a\nrequire example.com/agpl-thing v1.0.0\n",
    ".mvn/extensions.xml": "<extensions><extension><artifactId>agpl-thing</artifactId></extension></extensions>",
}


@pytest.mark.parametrize("name", UNSUPPORTED)
def test_list_of_an_ecosystem_that_lcc_does_not_support_is_named(project, name):
    project.write("package.json", APP)
    project.write(f"sub/{name}", UNSUPPORTED[name])
    result = project.scan()
    assert (result.code, result.errors, len(result.warnings)) == (0, [], 1)
    assert result.warnings[0].startswith(f"sub/{name}: LCC does not support this kind of package list.")
    assert project.scan("--exclude", f"sub/{name}").warnings == []


def test_unsupported_list_is_an_error_when_the_scan_finds_nothing(world):  # noqa: F811
    world.watch_warnings()
    empty = world.scan()
    assert (empty.code, empty.errors, empty.warnings) == (0, [], [])

    world.write("composer.json", UNSUPPORTED["composer.json"])
    world.write("ios/Podfile", "x")
    alone = world.scan()
    assert (alone.licenses, alone.warnings) == ({}, [])
    assert [error.partition(": ")[0] for error in alone.errors] == [f"could not read {world.root / name}" for name in ("composer.json", "ios/Podfile")]
    assert world.scan("--exclude", "composer.json", "--exclude", "ios").errors == []

    world.write("package.json", APP)
    beside = world.scan()
    assert (beside.errors, len(beside.warnings)) == ([], 2)


def test_license_file_does_not_count_as_a_package_beside_an_unsupported_list(world):  # noqa: F811
    world.watch_warnings()
    world.write("LICENSE", (Path(__file__).parents[2] / "LICENSE").read_text())
    only_license = world.scan()
    assert (len(only_license.licenses), only_license.errors, only_license.warnings) == (1, [], [])

    world.write("composer.json", UNSUPPORTED["composer.json"])
    with_list = world.scan()
    assert [error.partition(": ")[0] for error in with_list.errors] == [f"could not read {world.root / 'composer.json'}"]
    assert with_list.warnings == []

    world.write("package.json", '{"name": "x", "version": "1.0.0", "license": "MIT"}')
    with_package = world.scan()
    assert (with_package.errors, [line.partition(": ")[0] for line in with_package.warnings]) == ([], ["composer.json"])


@pytest.mark.parametrize(
    "name,content",
    [
        ("DESCRIPTION", "A short text about this project.\n"),
        ("Chart.yaml", "name: a\nversion: 1.0.0\n"),
        ("site/meta.yaml", "title: a page\n"),
        ("Project.toml", "[settings]\na = 1\n"),
        ("solver.mod", "GFORTRAN module version '15'\n"),
        ("data/extensions.xml", "<extensions><extension>.txt</extension></extensions>"),
        ("vendor/monolog/monolog/composer.json", UNSUPPORTED["composer.json"]),
        ("Pods/Thing/Package.swift", UNSUPPORTED["Package.swift"]),
        ("node_modules/a/composer.json", UNSUPPORTED["composer.json"]),
        # These lists name no package.
        ("composer.json", '{"name": "me/app", "license": "MIT", "require": {}}'),
        ("vcpkg.json", '{"name": "app"}'),
        ("dub.json", '{"name": "app", "dependencies": {}}'),
        ("Package.swift", 'let package = Package(name: "a", targets: [.target(name: "a", dependencies: ["b"])])'),
    ],
)
def test_file_that_is_no_list_of_the_project_is_not_named(project, name, content):
    project.write("package.json", APP)
    project.write(name, content)
    result = project.scan()
    assert (result.code, result.errors, result.warnings) == (0, [], [])


# --- Speed --------------------------------------------------------------------------------------


SPACES = " " * 200_000
SLOW = {
    "spaces before an option": ("requirements.txt", f"a{SPACES}-\n"),
    "spaces before a marker": ("requirements.txt", f"./a{SPACES}x\n"),
    "brackets": ("requirements.txt", "./" + "[" * 200_000 + "\n"),
    "npm range": ("package.json", '{"dependencies": {"a": "' + "x" * 200_000 + '"}}'),
    "npm operators": ("package.json", '{"name": "a", "version": "1.0.0", "dependencies": {"a": "' + "^" * 200_000 + '"}}'),
    "npm words": ("package.json", '{"name": "a", "version": "1.0.0", "dependencies": {"a": "' + ">= " * 70_000 + '"}}'),
    "long path": ("requirements.txt", "-r " + "*/" * 100_000 + "\n"),
    "settings": ("setup.cfg", "[options]\ninstall_requires =\n" + "a\n" * 100_000),
    "module lines": ("tools.mod", "module a\n" * 20_000),
    "Gradle conditions": ("build.gradle", "dependencies {\n" + "if (a) " * 30_000),
    "Gradle braces": ("build.gradle", "dependencies " + "{" * 200_000),
    "Gradle comments": ("build.gradle", "/*" * 100_000),
    "Gradle quotes": ("build.gradle", "dependencies {\n" + '\\"' * 100_000),
    "Gradle brackets": ("build.gradle", "dependencies { implementation " + "(" * 200_000),
    "Gemfile quotes": ("Gemfile", "gem " + "\\'" * 100_000),
    "Gemfile calls": ("Gemfile", "gem " * 50_000),
    "Gemfile commas": ("Gemfile", "gem 'a',\n" * 22_000),
    "Gradle commas": ("build.gradle", "dependencies {\n" + "api 'g:a:1',\n" * 15_000),
    "setup.py lists": ("setup.py", "from setuptools import setup\na0 = ['a', 'b']\n" + "".join(f"a{i}=a{i - 1}+a{i - 1}\n" for i in range(1, 26)) + "setup(install_requires=a25)\n"),
    "setup.py maps": ("setup.py", "from setuptools import setup\na0 = {'install_requires': ['b']}\n" + "".join(f"a{i}={{**a{i - 1},**a{i - 1}}}\n" for i in range(1, 26)) + "setup(**a25)\n"),
    "folder in a package-lock": ("package-lock.json", json.dumps({"packages": {"a/" * 50_000: {"dependencies": {f"c{i}": "1" for i in range(5000)}}}})),
    "uv sources": ("pyproject.toml", "[project]\ndependencies = [" + "".join(f"'a{i}', " for i in range(9000)) + "]\n[tool.uv.sources]\n" + "".join(f"a{i} = {{path = 'a'}}\n" for i in range(9000))),
    "Gradle calls in calls": ("build.gradle", "dependencies {\n" + "api(\n" * 30_000),
    "Gradle calls in calls, not too many": ("build.gradle", "dependencies {\n" + ("api(\n" * 150 + ")" * 150 + "\n") * 200 + "}"),
    "Gradle configurations": ("build.gradle", "configurations.a()" + ".b(c)" * 40_000 + "\n" + "configurations.a { withDependencies { add(b) } }\n" * 2_000),
    "Gradle blocks in blocks": ("build.gradle", ("withDependencies { " * 190 + "add(b) " * 50 + "}" * 190 + "\n") * 40),
    "Gradle calls in many blocks": ("build.gradle", "withDependencies { " * 190 + "x.add(b) " * 88_000 + "}" * 190),
    "Gradle returns": ("build.gradle", "dependencies {\n" + "return " * 60_000 + "\n}"),
    "folders in a go.work": ("go.work", "use " + "a/" * 100_000 + "\n"),
    "folders in a Gemfile": ("Gemfile", "gemspec path: '" + "a/" * 100_000 + "'\n"),
    "Gradle catalog": ("build.gradle", "dependencies {\n  api a" + ".get" * 50_000 + "\n}"),
}


DOUBLED = "a0: &a0 [x]\n" + "".join(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]\n" for i in range(1, 40))
ALIASES = {
    "environment.yml": DOUBLED + "dependencies:\n  - *a39\n",
    "environment-long.yml": f"a: &a {'x' * 100_000}\ndependencies: [{'*a,' * 25_000}]\n",
    "environment-loop.yml": "dependencies: &a\n  - pip: *a\n",
    "pnpm-lock.yaml": DOUBLED + "importers:\n  .:\n    dependencies: {a: {specifier: '1', version: *a39}}\n",
    "yarn.lock": f"__metadata:\n  version: 8\n{DOUBLED}'a@1':\n  version: 1.0.0\n  resolution: *a39\n",
    "pnpm-workspace.yaml": DOUBLED + "overrides: *a39\n",
}


@pytest.mark.parametrize("name", ALIASES)
def test_yaml_that_repeats_itself_without_end_is_an_error(project, name):
    project.write(name, ALIASES[name])
    project.write("package.json", APP)
    start = time.perf_counter()
    result = project.scan(offline=True)
    assert time.perf_counter() - start < 5
    assert len(result.errors) == 1
    assert result.errors[0].startswith(f"could not read {project.root / name}: it ")


def test_yaml_that_repeats_a_part_is_read(project):
    project.write("environment.yml", "x: &a\n  - lib=1.0.0\n  - pip: &b [other==2.0]\ndependencies: *a\n")
    result = project.scan()
    assert (packages(result), result.errors) == ({("lib", "1.0.0"): None, ("other", "2.0"): "MIT"}, [])


@pytest.mark.parametrize("case", SLOW)
def test_crafted_manifest_does_not_stop_a_scan(project, case):
    project.write(*SLOW[case])
    start = time.perf_counter()
    project.scan(offline=True)
    assert time.perf_counter() - start < 5


# --- Answers of the registries ----------------------------------------------------------------------


class BrokenAnswer:
    headers: dict[str, str] = {}

    def __init__(self, text: str, status_code: int = 200) -> None:
        self.text, self.content, self.status_code = text, text.encode(), status_code

    def json(self) -> Any:
        return json.loads(self.text)


@pytest.mark.parametrize("text", ["<html>busy</html>", "[]", '"text"'])
def test_broken_answer_of_a_registry_is_said_and_not_kept(project, text):
    project.write("requirements.txt", "lib==1.0\n")
    project.write("package.json", {"dependencies": {"lib": "1.0.0"}})
    good = requests.get
    project.monkeypatch.setattr(requests, "get", lambda *_, **__: BrokenAnswer(text))
    result = project.scan()
    assert result.code == 2
    for finding in result.findings:
        if finding["component"]["name"] == "lib":
            assert {item["resolver"] for item in finding["component"]["metadata"]["resolver_errors"]} == {"registry", "clearlydefined"}
    project.monkeypatch.setattr(requests, "get", good)
    assert set(packages(project.scan()).values()) == {"MIT"}


def answer_with(project, host: str, status: int, text: str) -> list[str]:
    """Each request to ``host`` gets this answer. The result is the list of these requests."""
    good, asked = requests.get, []

    def get(url: str, **options: Any) -> Any:
        if f"//{host}/" not in url:
            return good(url, **options)
        asked.append(url)
        return BrokenAnswer(text, status)

    project.monkeypatch.setattr(requests, "get", get)
    return asked


def test_empty_answer_of_clearlydefined_means_not_found_and_is_kept(project):
    """ClearlyDefined answers status 200 without any text for a Go module that it does not know."""
    project.write("go.mod", "module m\nrequire example.com/lib v1.0.0\n")
    asked = answer_with(project, "api.clearlydefined.io", 200, "")
    for _ in range(2):
        result = project.scan()
        assert "resolver_errors" not in result.findings[0]["component"]["metadata"]
        assert (packages(result), result.code, result.errors, result.warnings) == ({("example.com/lib", "v1.0.0"): None}, 2, [], [])
        # One question in the first scan, and none in the second one.
        assert len(asked) == 1


@pytest.mark.parametrize(
    ("host", "status", "text"),
    [("api.clearlydefined.io", 204, ""), ("api.clearlydefined.io", 304, ""), ("api.clearlydefined.io", 200, "\ufeff"), ("registry.npmjs.org", 200, ""), ("pypi.org", 200, ""), ("pypi.org", 204, "")],
)  # fmt: skip
def test_other_empty_answer_is_a_lookup_error_and_is_not_kept(project, host, status, text):
    if host == "registry.npmjs.org":
        project.write("package.json", {"dependencies": {"lib": "1.0.0"}})
    else:
        project.write("requirements.txt", "lib==1.0\n")
    asked = answer_with(project, host, status, text)
    for count in (1, 2):
        finding = next(item for item in project.scan().findings if item["component"]["name"] == "lib")
        errors = finding["component"]["metadata"]["resolver_errors"]
        assert [f"the answer of {host} is not a JSON object" in str(error) for error in errors] == [True]
        # The second scan asks again.
        assert len(asked) == count


def test_package_that_the_registry_does_not_have_is_said(world):  # noqa: F811
    world.write("requirements.txt", "lib==1.0\n")
    for _ in range(2):
        result = world.scan()
        metadata = result.findings[0]["component"]["metadata"]
        assert metadata["lookup"] == "not found in the registry (pypi.org)"
        assert "resolver_errors" not in metadata
        assert (result.code, result.errors) == (2, [])


# --- Maven --------------------------------------------------------------------------------------------


def pom(body: str, name: str = "app", version: str = "1.0", parent: str = "") -> str:
    parent = f"<parent><groupId>me</groupId><artifactId>{parent}</artifactId><version>1.0</version></parent>" if parent else ""
    return f"<project>{parent}<groupId>me</groupId><artifactId>{name}</artifactId><version>{version}</version>{body}</project>"


def maven(name: str, version: str = "", group: str = "me") -> str:
    group, version = f"<groupId>{group}</groupId>" if group else "", f"<version>{version}</version>" if version else ""
    return f"<dependency>{group}<artifactId>{name}</artifactId>{version}</dependency>"


LICENSED = "<licenses><license><name>MIT</name></license></licenses>"
MODULES = "<modules><module>core</module><module>app</module></modules>"


@pytest.mark.parametrize("parent", ["", "outside"])
def test_maven_dependency_without_a_version_is_not_the_module_of_the_project(project, parent):
    project.write("core/pom.xml", pom(LICENSED, "core"))
    project.write("app/pom.xml", pom(f"{LICENSED}<dependencies>{maven('core')}</dependencies>", "app", parent=parent))
    result = project.scan()
    assert packages(result) == {("me:app", "1.0"): "MIT", ("me:core", "1.0"): "MIT", ("me:core", "*"): None}
    assert result.code == 2


@pytest.mark.parametrize(
    ("managed", "is_own"),
    [("1.0", True), ("${project.version}", True), ("${core.version}", True), ("6.6.6", False)],
)
def test_managed_version_inside_the_scan_decides(project, managed, is_own):
    project.write(
        "pom.xml",
        pom(f"{LICENSED}{MODULES}<properties><core.version>1.0</core.version></properties><dependencyManagement><dependencies>{maven('core', managed)}</dependencies></dependencyManagement>", "top"),
    )
    project.write("core/pom.xml", pom("", "core", parent="top"))
    project.write("app/pom.xml", pom(f"<dependencies>{maven('core')}</dependencies>", "app", parent="top"))
    result = project.scan()
    assert result.versions("me:core") == (["1.0"] if is_own else ["1.0", "6.6.6"])
    assert result.code == (0 if is_own else 2)


def test_pom_with_another_name_is_read(project):
    project.write("pom-java8.xml", pom(f"<dependencies>{maven('agpl-thing', '1', 'x')}</dependencies>"))
    project.write("pom-rules.xml", "<rules/>")
    result = project.scan()
    assert packages(result)[("x:agpl-thing", "1")] is None
    assert (result.code, result.errors) == (2, [])


def test_every_place_of_a_pom_is_read(project):
    project.write(
        "pom.xml",
        pom(
            f"{LICENSED}<profiles><profile><dependencyManagement><dependencies>{maven('a', '1')}</dependencies></dependencyManagement></profile></profiles>"
            f"<build><plugins><plugin><artifactId>p</artifactId><dependencies>{maven('b', '1')}</dependencies></plugin></plugins></build>"
            f"<dependencies>{maven('c', '1', group='')}</dependencies>"
        ),
    )
    result = project.scan()
    assert sorted(packages(result)) == [("me:a", "1"), ("me:app", "1.0"), ("me:b", "1")]
    assert len(result.errors) == 1
    assert "no groupId" in result.errors[0]


def test_maven_version_of_the_parent_is_filled_in(project):
    project.write("pom.xml", pom(LICENSED + MODULES, "top"))
    project.write("core/pom.xml", pom("", "core", parent="top"))
    project.write("app/pom.xml", pom(f"<dependencies>{maven('core', '${project.parent.version}')}</dependencies>", "app", parent="top"))
    result = project.scan()
    assert result.versions("me:core") == ["1.0"]
    assert result.code == 0


def test_big_maven_project_does_not_stop_a_scan(project):
    names = range(2000)
    managed = "".join(maven(f"a{i}", f"${{v{i}}}", "g") for i in names)
    values = "".join(f"<v{i}>1.{i}</v{i}>" for i in names)
    modules = "".join(f"<module>m{i}</module>" for i in range(300))
    project.write("pom.xml", pom(f"<modules>{modules}</modules><properties>{values}</properties><dependencyManagement><dependencies>{managed}</dependencies></dependencyManagement>", "top"))
    for i in range(300):
        project.write(f"m{i}/pom.xml", pom(f"<dependencies>{''.join(maven(f'a{1999 - j}', '', 'g') for j in range(10))}</dependencies>", f"m{i}", parent="top"))
    start = time.perf_counter()
    result = project.scan(offline=True)
    assert time.perf_counter() - start < 5
    assert ("g:a1999", "1.1999") in packages(result)


def test_list_of_versions_that_imports_others_is_followed_once(project):
    """Each list imports two others, which import the next two. LCC does not go through them again and again."""
    def imports(*names: str) -> str:
        entries = "".join(maven(name, "1.0").replace("</dependency>", "<scope>import</scope></dependency>") for name in names)
        return f"<dependencyManagement><dependencies>{entries}</dependencies></dependencyManagement>"

    for i in range(25):
        for side in "ab":
            project.write(f"{side}{i}/pom.xml", pom(imports(f"a{i + 1}", f"b{i + 1}"), f"{side}{i}"))
    project.write("a25/pom.xml", pom(f"<dependencyManagement><dependencies>{maven('agpl-thing', '6.6.6', 'x')}</dependencies></dependencyManagement>", "b25"))
    project.write("app/pom.xml", pom(f"{imports('a0')}<dependencies>{maven('agpl-thing', '', 'x')}{maven('other', '', 'x')}</dependencies>"))
    start = time.perf_counter()
    found = packages(project.scan(offline=True))
    assert time.perf_counter() - start < 5
    assert {("x:agpl-thing", "6.6.6"), ("x:other", "*")} <= set(found)


# --- Nothing is skipped in silence -----------------------------------------------------------------------


@pytest.mark.parametrize("name", ["Gemfile", "go.mod", "build.gradle", "my.gemspec"])
def test_manifest_with_other_bytes_is_an_error(project, name):
    project.write(name, b"\x00\xff\xfe\x9c\x01 \xfa\xfb\n")
    errors = project.scan(offline=True).errors
    assert errors
    assert all(str(project.root / name) in error for error in errors)


@pytest.mark.parametrize("name", ["Gemfile", "build.gradle"])
def test_comment_with_another_encoding_is_no_error(project, name):
    comment = {"Gemfile": b"# caf\xe9\n", "build.gradle": b"// caf\xe9\n"}[name]
    project.write(name, comment)
    assert project.scan(offline=True).errors == []


SKIPPED = {
    "yarn entry without a version": ("yarn.lock", 'a@^1:\n  version "1.0.0"\n\nagpl-thing@^1:\n  resolved "https://registry.yarnpkg.com/x"\n'),
    "npm list": ("package.json", '{"dependencies": ["agpl-thing"]}'),
    "npm version": ("package.json", '{"dependencies": {"agpl-thing": 6}}'),
    "npm lock": ("package-lock.json", '{"packages": ["agpl-thing"]}'),
    "Cargo list": ("Cargo.toml", 'dependencies = ["agpl-thing"]\n'),
    "Cargo lock": ("Cargo.lock", '[[package]]\nname = "agpl-thing"\n'),
    "PEP 621 text": ("pyproject.toml", '[project]\nname = "x"\ndependencies = "agpl-thing"\n'),
    "Poetry list": ("pyproject.toml", '[tool.poetry]\ndependencies = ["agpl-thing"]\n'),
    "Poetry lock": ("poetry.lock", '[[package]]\nname = "agpl-thing"\n'),
    "setup.cfg": ("setup.cfg", "[options]\ninstall_requires =\nagpl-thing\n"),
    "conda map": ("environment.yml", "dependencies:\n  agpl-thing: 1\n"),
    "conda entry": ("environment.yml", "dependencies:\n  - npm: [agpl-thing]\n"),
    "project.json": ("project.json", '{"dependencies": ["agpl-thing"]}'),
    "Paket": ("paket.dependencies", "github me/agpl-thing src/a.fs\n"),
    "go.mod": ("go.mod", "module m\nrequires agpl-thing v1.0.0\n"),
    "conflict": ("Gemfile.lock", "GEM\n  specs:\n<<<<<<< HEAD\n    agpl-thing (1.0)\n>>>>>>> x\n"),
}


@pytest.mark.parametrize("case", SKIPPED)
def test_part_of_a_manifest_that_lcc_cannot_read_is_an_error(project, case):
    name, content = SKIPPED[case]
    project.write(name, content)
    errors = project.scan(offline=True).errors
    assert len(errors) == 1
    assert errors[0].startswith(f"could not read {project.root / name}: ")


def test_link_to_a_folder_outside_the_project_is_named(project):
    (project.home / "elsewhere").mkdir()
    (project.home / "elsewhere" / "requirements.txt").write_text("agpl-thing\n")
    (project.root / "inside").mkdir()
    (project.root / "linked").symlink_to(project.home / "elsewhere")
    (project.root / "same").symlink_to(project.root / "inside")
    result = project.scan(offline=True)
    assert (packages(result), result.errors, result.code) == ({}, [], 0)
    assert len(result.warnings) == 1
    assert result.warnings[0].startswith("linked: ")
    project.scan("--exclude", "linked", offline=True)
    assert project.warnings == []


def test_package_json_in_a_folder_for_build_output_is_named(project):
    project.write("package.json", APP)
    project.write("packages/build/package.json", {"name": "b", "dependencies": {"agpl-thing": "1.0.0"}})
    result = project.scan(offline=True)
    assert [warning for warning in result.warnings if warning.startswith("packages/build/package.json: ")]


def test_no_package_from_another_place_is_asked_for_by_name(project):
    """Every registry request in a project with one dependency of each local kind."""
    project.write(
        "package.json",
        {**APP, "dependencies": {"p-file": "file:../a", "p-git": "git+ssh://host/a", "p-url": "https://host/a.tgz", "p-hub": "me/a", "p-jsr": "jsr:@me/a", "p-alias": "npm:b@1",
                                 "p-work": "workspace:*", "open-one": "1.0.0"}},
    )  # fmt: skip
    project.write("environment.yml", "dependencies:\n  - p-conda\n")
    project.write("requirements.txt", "p-pip @ https://host/a.whl\n-e ../p-path\nopen-two==1.0\n")
    project.write("pyproject.toml", '[tool.poetry.dependencies]\np-poetry = { path = "../a" }\n')
    project.write("go.mod", "module m\nrequire p-go v1.0.0\nreplace p-go => ../a\n")
    result = project.scan()
    assert sorted(name for name, _ in packages(result) if name.startswith("p-")) == [
        "p-alias", "p-conda", "p-file", "p-git", "p-go", "p-hub", "p-jsr", "p-path", "p-pip", "p-poetry", "p-url", "p-work",
    ]  # fmt: skip
    assert project.requests
    assert all("open-" in url for url in project.requests)
