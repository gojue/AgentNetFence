#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Validate the comparison JSON and match it to this run's Go test results."""
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
COMPARISONS = ROOT / "e2e/comparisons"
GO_MODULE, = re.findall(r"^module[ \t]+(\S+)", (ROOT / "go.mod").read_text(encoding="utf-8"), re.MULTILINE)
SAMPLES = {"C": ("CubeSandbox", 102), "O": ("OpenSandbox", 104), "E": ("E2B", 90)}
SCENARIOS = {f"T{i:02d}" for i in range(1, 18)}
CATEGORIES = {"原同类", "原异义", "关键断言", "部分相关", "缺专项"}
TEST_FILE = re.compile(r"(?:internal|cmd)/[\w-]+/[\w-]+_test\.go")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def go_test(package, name):
    """Match the exact package and test name emitted by go test -json."""
    return f"{GO_MODULE}/{package}", name


def unique_keys(pairs):
    # By default json.load silently keeps only the last occurrence of a key.
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_keys)


def compare_samples(rows, scenarios):
    """Keep the historical evidence separate from the current assessment."""
    expected = {f"{prefix}{i:03d}": project for prefix, (project, n) in SAMPLES.items()
                for i in range(1, n + 1)}
    entries = {}
    require(isinstance(rows, list), "expected an array of source samples")
    for row in rows:
        require(isinstance(row, dict), "expected a source sample")
        code = row.get("编号")
        require(isinstance(code, str) and code in expected and code not in entries
                and expected[code] == row.get("项目"), f"unexpected or duplicate source sample {code}")
        for key in ("证据层级", "上游断言与证据限制", "固定版本源码", "主要验收组", "对比结论"):
            require(isinstance(row.get(key), str) and row[key].strip(), f"missing {key} for {code}")
        entries[code] = row
    require(entries.keys() == expected.keys(), "incomplete 296-sample comparison baseline")

    require(isinstance(scenarios, dict) and scenarios.keys() == SCENARIOS,
            "missing or unexpected scenarios in T01-T17")
    seen = set()
    for group, scenario in scenarios.items():
        require(isinstance(scenario, dict) and scenario.keys() == {"samples", "tests"},
                f"invalid scenario {group}")
        categories = scenario["samples"]
        require(isinstance(categories, dict) and categories.keys() == CATEGORIES,
                f"invalid sample categories in {group}")
        for category, codes in categories.items():
            require(isinstance(codes, list), f"expected a list in {group} {category}")
            for code in codes:
                require(isinstance(code, str) and code in entries and code not in seen,
                        f"unknown or repeated sample {code}")
                source = entries[code]
                require(source["主要验收组"] == group, f"wrong primary scenario for {code}")
                for original, label in (("已有同类", "原同类"), ("语义不同", "原异义")):
                    require((category == label) == (source["对比结论"] == original),
                            f"changed historical classification for {code}")
                seen.add(code)
    require(seen == entries.keys(), f"unmapped samples: {sorted(entries.keys() - seen)}")
    return len(seen)


def check_tests(scenarios, passed):
    mapped = set()
    for group, scenario in scenarios.items():
        tests = scenario["tests"]
        require(isinstance(tests, list) and tests, f"missing tests for {group}")
        seen = set()
        for test in tests:
            require(isinstance(test, dict) and test.keys() == {"file", "name"},
                    f"invalid test in {group}")
            rel, name = test["file"], test["name"]
            require(isinstance(rel, str) and TEST_FILE.fullmatch(rel)
                    and isinstance(name, str) and re.fullmatch(r"Test\w+", name),
                    f"invalid test reference in {group}: {rel} {name}")
            source = (ROOT / rel).read_text(encoding="utf-8")
            require(re.search(rf"^func {name}\(\w+ \*testing\.T\) \{{", source, re.MULTILINE),
                    f"missing declaration for {group}: {rel} {name}")
            key = go_test(Path(rel).parent.as_posix(), name)
            require(key not in seen, f"duplicate test in {group}: {key}")
            if passed is not None:
                require(key in passed, f"missing current Go PASS for {group}: {key}")
            seen.add(key)
        mapped.update(seen)
    return len(mapped)


def check_coverage(passed=None):
    """Check source declarations and, when supplied, this run's exact Go PASS keys."""
    rows = read_json(COMPARISONS / "network-e2e.json")
    scenarios = read_json(COMPARISONS / "coverage.json")
    count = compare_samples(rows, scenarios)
    mapped = check_tests(scenarios, passed)
    mode = "source declarations only" if passed is None else "current Go PASS records"
    print(f"Network comparison: {count} samples, {len(scenarios)} scenarios, "
          f"{mapped} distinct Go tests ({mode})")


if __name__ == "__main__":
    check_coverage()
