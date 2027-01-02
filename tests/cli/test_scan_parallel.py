"""Lookups at the same time. The report must be the same as with one lookup after another."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import requests

from lcc import scanner
from lcc.cache import Cache, FileCache
from lcc.config import LCCConfig
from tests.cli.test_scan_assets import MIT, Answer, World, world  # noqa: F401  (world is a fixture)

NAMES = [f"package-{number:02}" for number in range(40)]
LICENSES = ["MIT", "AGPL-3.0-only", "Apache-2.0", "UNLICENSED"]


@pytest.fixture
def slow(world: World) -> World:  # noqa: F811
    """A project with 40 npm packages, and a registry that needs some time for each answer."""
    world.write("LICENSE", MIT)
    world.write("package.json", {"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": dict.fromkeys(NAMES, "1.0.0")})
    for number, name in enumerate(NAMES):
        world.publish(name, "1.0.0", LICENSES[number % 4])
    world.monkeypatch.setattr("lcc.resolution.registries._PAUSE", 0, raising=False)
    return world


def answer_slowly(world: World, pause: Any) -> dict[str, int]:
    """Every answer of npm waits ``pause(name)`` seconds. Gives back how many requests were open at the same time."""
    counts = {"now": 0, "most": 0}
    lock = threading.Lock()

    def get(url: str, **options: Any) -> Any:
        with lock:
            counts["now"] += 1
            counts["most"] = max(counts["most"], counts["now"])
        try:
            time.sleep(pause(url) if "registry.npmjs.org" in url else 0)
            return world.answer(url, **options)
        finally:
            with lock:
                counts["now"] -= 1

    world.monkeypatch.setattr(requests, "get", get)
    return counts


def report_of(world: World) -> dict[str, Any]:
    """The report without the time, after a scan with an empty cache."""
    for path in (world.home / "cache").glob("*"):
        path.unlink()
    world.scan()
    data = json.loads((world.home / "report.json").read_text(encoding="utf-8"))
    data["summary"].pop("duration_seconds", None)
    data["summary"].pop("generated_at", None)
    data["summary"]["context"].pop("generated_at", None)
    return data


def test_eight_lookups_run_at_the_same_time_and_no_more(slow):
    counts = answer_slowly(slow, lambda url: 0.05)
    start = time.monotonic()
    result = slow.scan()
    # One after another needs at least 40 * 0.05 = 2 seconds.
    assert time.monotonic() - start < 2
    assert counts["most"] == 8
    assert result.code == 2


def test_report_is_the_same_in_every_run_and_as_with_one_lookup(slow):
    # Later packages are answered first.
    answer_slowly(slow, lambda url: 0.02 if url.split("package-")[1][:2] < "20" else 0.001)
    parallel = report_of(slow)
    assert report_of(slow) == parallel
    slow.monkeypatch.setattr(scanner, "_LOOKUPS", 1)
    assert report_of(slow) == parallel
    names = [finding["component"]["name"] for finding in parallel["findings"]]
    assert [name for name in names if name.startswith("package-")] == NAMES


def test_one_failed_lookup_does_not_stop_the_others(slow):
    answer = slow.answer

    def get(url: str, **options: Any) -> Any:
        if "package-07" in url:
            raise requests.ConnectionError("down")
        return answer(url, **options)

    slow.monkeypatch.setattr(requests, "get", get)
    licenses = slow.scan().licenses
    assert licenses[("package-07", "1.0.0")] is None
    assert [licenses[(name, "1.0.0")] for name in NAMES[:7]] == ["MIT", "AGPL-3.0-only", "Apache-2.0", "UNLICENSED", "MIT", "AGPL-3.0-only", "Apache-2.0"]
    assert sum(license is not None for license in licenses.values()) >= 39


class Busy(Answer):
    def __init__(self, status: int) -> None:
        super().__init__(None)
        self.status_code = status


@pytest.mark.parametrize(
    "failure,requests_expected,license",
    [(requests.ReadTimeout("slow"), 2, "MIT"), (503, 2, "MIT"), (502, 2, "MIT"), (500, 1, None), (requests.ConnectionError("down"), 1, None)],
)
def test_second_request_only_after_a_timeout_or_a_busy_server(slow, failure, requests_expected, license):
    answer, asked = slow.answer, Counter()

    def get(url: str, **options: Any) -> Any:
        asked[url] += 1
        if "registry.npmjs.org/package-00/" in url and asked[url] == 1:
            if isinstance(failure, Exception):
                raise failure
            return Busy(failure)
        return answer(url, **options)

    slow.monkeypatch.setattr(requests, "get", get)
    assert slow.scan().licenses[("package-00", "1.0.0")] == license
    assert asked["https://registry.npmjs.org/package-00/1.0.0"] == requests_expected
    assert asked["https://registry.npmjs.org/package-01/1.0.0"] == 1


def test_server_that_stays_busy_gets_two_requests(slow):
    asked: Counter[str] = Counter()

    def get(url: str, **_: Any) -> Any:
        asked[url] += 1
        return Busy(503)

    slow.monkeypatch.setattr(requests, "get", get)
    result = slow.scan()
    assert set(asked.values()) == {2}
    assert result.code == 2
    assert all(license is None for (name, _), license in result.licenses.items() if name in NAMES)


def test_packages_without_an_answer_of_clearly_defined_are_named(slow):
    answer = slow.answer

    def get(url: str, **options: Any) -> Any:
        if "clearlydefined" in url and "package-3" in url:
            raise requests.ReadTimeout("slow")
        return answer(url, **options)

    slow.monkeypatch.setattr(requests, "get", get)
    slow.watch_warnings()
    # A package without any license is unresolved anyway, so the line does not count it.
    slow.publish("package-31", "1.0.0", "")
    result = slow.scan()
    assert result.errors == []
    assert len(result.warnings) == 1
    assert result.warnings[0].startswith("ClearlyDefined gave no answer for 9 packages (package-30, package-32, package-33, package-34, package-35 and 4 more).")
    assert "registry" in result.warnings[0]
    slow.monkeypatch.setattr(requests, "get", answer)
    assert slow.scan().warnings == []


def test_cache_file_is_never_read_half_written(tmp_path):
    cache = FileCache(tmp_path, 60)
    value = {"text": "x" * 200_000}
    cache.set("key", value)
    with ThreadPoolExecutor(8) as pool:
        for number in range(200):
            pool.submit(cache.set, "key", value)
            if number % 2:
                pool.submit(cache.set, f"key {number}", value)
        answers = list(pool.map(lambda _: cache.get("key"), range(400)))
    assert all(answer == value for answer in answers)
    assert not list(tmp_path.glob("*.tmp"))


def test_cache_counts_every_read(tmp_path):
    config = LCCConfig()
    config.cache_dir, config.redis_url = tmp_path, None
    cache = Cache(config)
    cache.set("key", 1)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: cache.get("key"), range(2000)))
    assert cache.get_metrics()["hits"]["file"] == 2000


def test_report_does_not_depend_on_the_order_of_python_sets(tmp_path):
    """Python mixes the order of a set in every new process."""
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "package.json").write_text(json.dumps({"name": "app", "dependencies": dict.fromkeys(NAMES, "1.0.0")}))
    entries = {f"node_modules/{name}": {"version": "1.0.0", "dependencies": {"shared": "1"}} for name in NAMES} | {"node_modules/shared": {"version": "1.0.0"}}
    (tmp_path / "project" / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": dict.fromkeys(NAMES, "1.0.0")}, **entries}}))
    reports = []
    for seed in ("1", "2"):
        command = [sys.executable, "-m", "lcc.cli.main", "scan", "project", "--offline", "--format", "json", "--output", f"{seed}.json"]
        subprocess.run(command, env={**environment(tmp_path), "PYTHONHASHSEED": seed}, cwd=tmp_path, capture_output=True, check=False)
        reports.append(json.loads((tmp_path / f"{seed}.json").read_text(encoding="utf-8"))["findings"])
    assert len(reports[0]) == len(NAMES) + 2
    assert reports[0] == reports[1]


def environment(home: Path) -> dict[str, str]:
    source = Path(scanner.__file__).resolve().parents[1]
    return {**os.environ, "HOME": str(home), "LCC_CACHE_DIR": str(home / "cache"), "LCC_LLM_PROVIDER": "disabled", "PYTHONPATH": str(source)}


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no SIGINT for one process")
def test_ctrl_c_stops_a_scan_at_once(tmp_path):
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "package.json").write_text(json.dumps({"name": "app", "dependencies": dict.fromkeys(NAMES, "1.0.0")}))
    code = f"""
        import signal, time, requests
        # A shell turns SIGINT off for its background jobs.
        signal.signal(signal.SIGINT, signal.default_int_handler)
        def get(url, **_):
            print("asked", flush=True)
            time.sleep(60)
        requests.get = get
        from lcc.cli.main import main
        main(["scan", {str(tmp_path / 'project')!r}, "--format", "json", "--output", {str(tmp_path / 'report.json')!r}])
    """
    process = subprocess.Popen([sys.executable, "-c", textwrap.dedent(code)], env=environment(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert process.stdout is not None
        while "asked" not in process.stdout.readline():
            assert process.poll() is None, process.stderr and process.stderr.read()
        start = time.monotonic()
        process.send_signal(signal.SIGINT)
        process.wait(timeout=20)
        assert time.monotonic() - start < 10
        assert process.returncode != 0
        assert not (tmp_path / "report.json").exists()
    finally:
        process.kill()
        process.communicate()
