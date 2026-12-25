#!/usr/bin/env python3
# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check the network comparison index without treating static links as test results."""
import csv
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
COMPARISONS = ROOT / "docs/comparisons"
GO_MODULE, = re.findall(r"^module[ \t]+(\S+)", (ROOT / "go.mod").read_text(encoding="utf-8"), re.MULTILINE)
SAMPLES = {"C": ("CubeSandbox", 102), "O": ("OpenSandbox", 104), "E": ("E2B", 90)}
GROUP = re.compile(r"T\d{2}")
TEST_LINK = re.compile(r"\[(Test\w+)\]\(\.\./\.\./((?:internal|cmd)/[\w-]+/[\w-]+_test\.go)\)")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def go_test(package, name):
    """Match the exact package and test name emitted by go test -json."""
    return f"{GO_MODULE}/{package}", name


def groups():
    text = (ROOT / "docs/requirements.md").read_text(encoding="utf-8")
    found = re.findall(r"^\| (T\d{2}) \|", text, re.MULTILINE)
    expected = {f"T{i:02d}" for i in range(1, 18)}
    require(set(found) == expected and len(found) == len(expected), "review the T01-T17 baseline")
    return expected


def table(text, heading, fields, expected):
    section = text.split("## " + heading + "\n", 1)
    require(len(section) == 2, f"missing comparison section {heading}")
    result = {}
    for line in section[1].split("\n## ", 1)[0].splitlines():
        if not line.startswith("| T"):
            continue
        cells = [field.strip() for field in line.strip("|").split("|")]
        group = cells[0]
        require(len(cells) == fields and all(cells) and GROUP.fullmatch(group)
                and group not in result, f"invalid or duplicate {group} in {heading}")
        result[group] = cells[1:]
    require(result.keys() == expected, f"missing or unexpected scenarios in {heading}")
    return result


def compare_samples(rows):
    # Keep the immutable comparison baseline distinct from the current assessment.
    expected = {f"{prefix}{i:03d}": project for prefix, (project, n) in SAMPLES.items()
                for i in range(1, n + 1)}
    entries = {}
    with (COMPARISONS / "network-e2e.csv").open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            code = row["编号"]
            require(code not in entries and expected.get(code) == row["项目"],
                    f"unexpected or duplicate source sample {code}")
            require(row["证据层级"] and row["上游断言与证据限制"] and row["固定版本源码"],
                    f"incomplete source evidence for {code}")
            entries[code] = row
    require(entries.keys() == expected.keys(), "incomplete 296-sample comparison baseline")
    seen = set()
    for group, columns in rows.items():
        for index, contents in enumerate(columns):
            if contents == "—":
                continue
            for code in contents.split():
                require(code in entries and code not in seen, f"unknown or repeated sample {code}")
                source = entries[code]
                require(source["主要验收组"] == group, f"wrong primary scenario for {code}")
                # Preserve the two exclusions on both sides of the comparison.
                for original, column in (("已有同类", 0), ("语义不同", 1)):
                    require((index == column) == (source["对比结论"] == original),
                            f"changed historical classification for {code}")
                seen.add(code)
    require(seen == entries.keys(), f"unmapped samples: {sorted(entries.keys() - seen)}")
    return len(seen)


def check_coverage(passed=None):
    """Check source declarations and, when supplied, this run's exact Go PASS keys."""
    text = (COMPARISONS / "roadmap-e2e.md").read_text(encoding="utf-8")
    expected = groups()
    count = compare_samples(table(text, "逐项归类", 6, expected))
    evidence = table(text, "场景与测试", 4, expected)
    mapped = set()
    for group, (links, _, _) in evidence.items():
        for link in links.split("、"):
            match = TEST_LINK.fullmatch(link)
            require(match is not None, f"invalid test link in {group}: {link}")
            name, rel = match.groups()
            source = (ROOT / rel).read_text(encoding="utf-8")
            require(re.search(rf"^func {name}\(\w+ \*testing\.T\) \{{", source, re.MULTILINE),
                    f"missing declaration for {group}: {rel} {name}")
            key = go_test(Path(rel).parent.as_posix(), name)
            if passed is not None:
                require(key in passed, f"missing current Go PASS for {group}: {key}")
            mapped.add(key)
    mode = "source declarations only" if passed is None else "current Go PASS records"
    print(f"Network comparison: {count} samples, {len(evidence)} scenarios, "
          f"{len(mapped)} distinct Go tests ({mode})")


if __name__ == "__main__":
    check_coverage()
