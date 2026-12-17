#!/usr/bin/env python3
"""Fail if unit-test statement coverage drops below the committed baseline.

Usage: python3 -I scripts/coverage-gate.py [--update | --report-only]

Two figures are gated, per GOOS because build tags change what is compiled:
"repo" (every package) and "docker_helper" (the files in HELPER_FILES). The
baselines live in .github/coverage-baseline.json and only go up: --update
raises the current platform's values and refuses to lower one.
"""

import argparse
import json
import math
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / ".github" / "coverage-baseline.json"
MODULE = "github.com/asnowfix/secret/"
HELPER_FILES = ("cmd/dockercredential.go", "cmd/docker-credential-secret/main.go")


def go(*args: str) -> str:
    return subprocess.run(
        ["go", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    ).stdout


def measure() -> dict[str, float]:
    with tempfile.TemporaryDirectory() as tmp:
        profile = pathlib.Path(tmp) / "coverage.out"
        # Not through go(): the test output is what explains a failure.
        command = ["go", "test", "-count=1", f"-coverprofile={profile}", "./..."]
        sys.stdout.flush()
        if subprocess.run(command, cwd=ROOT).returncode != 0:
            sys.exit("FAIL: go test failed")
        lines = profile.read_text(encoding="utf-8").splitlines()

    # "<file>:<range> <statements> <hit count>", after a "mode:" header.
    blocks: dict[str, tuple[int, bool]] = {}
    for line in lines[1:]:
        location, statements, count = line.rsplit(" ", 2)
        hit = blocks.get(location, (0, False))[1] or int(count) > 0
        blocks[location] = (int(statements), hit)

    def percent(prefixes: tuple[str, ...] | None) -> float:
        picked = [
            value
            for location, value in blocks.items()
            if prefixes is None or location.rsplit(":", 1)[0] in prefixes
        ]
        total = sum(statements for statements, _ in picked)
        covered = sum(statements for statements, hit in picked if hit)
        if total == 0:
            sys.exit(f"no statements measured for {prefixes or 'the repository'}")
        # Rounded down to one decimal, which is also the gate's only slack.
        return math.floor(covered * 1000 / total) / 10

    for name in HELPER_FILES:
        if not any(loc.startswith(MODULE + name + ":") for loc in blocks):
            sys.exit(f"{name} is missing from the coverage profile")
    return {
        "repo": percent(None),
        "docker_helper": percent(tuple(MODULE + name for name in HELPER_FILES)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="raise this platform's baselines")
    mode.add_argument("--report-only", action="store_true", help="measure without gating")
    args = parser.parse_args()

    goos = go("env", "GOOS").strip()
    measured = measure()
    baselines = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() else {}
    baseline = baselines.get(goos, {})

    report = [f"Coverage on {goos} (statements)", "", "| figure | measured | baseline |", "|---|---|---|"]
    for figure, value in measured.items():
        report.append(f"| {figure} | {value:.1f}% | {baseline.get(figure, 'none')} |")
    text = "\n".join(report) + "\n"
    print(text, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)

    if args.report_only:
        return 0

    lower = [f for f, v in measured.items() if f in baseline and v < baseline[f]]
    for figure in lower:
        print(f"FAIL: {figure} coverage {measured[figure]:.1f}% is below the baseline {baseline[figure]}%")
    if lower:
        return 1
    if args.update:
        baselines[goos] = measured
        BASELINE.write_text(json.dumps(baselines, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"updated {BASELINE.relative_to(ROOT).as_posix()}")
        return 0
    missing = [f for f in measured if f not in baseline]
    if missing:
        print(f"FAIL: no baseline for {goos} {', '.join(missing)}; run with --update and commit the file")
        return 1
    if any(measured[f] > baseline[f] for f in measured):
        print("Coverage is above the baseline; consider raising it with --update.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
