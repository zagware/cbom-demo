#!/usr/bin/env python3
"""Check every demo PR against scenarios.json.

For each scenario, reads the PR's latest Zagware comment and its scan check run
with `gh` (read-only) and compares them with the expectation:

- the check run concluded `pass` or `fail`;
- the CBOM section's new findings are exactly the expected rows
  (severity, asset, file, line);
- the "No new risky cryptography" line is there exactly when `none_new` is true;
- the policy line, library count and files-not-inspected note are there exactly
  when the scenario expects them (and say what it expects).

Prints one table row per PR and exits 1 on any mismatch.

    scripts/verify_prs.py              # every scenario
    scripts/verify_prs.py --pr 27      # one PR (repeatable)
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MARKER = "<!-- zagware-scanner -->"
CBOM_HEADING = "## 🔐 Zagware CBOM"
SECTION_ENDS = ("📋 Suppress findings", "\n---\n", "<sub>Zagware Scanner")
ROW = re.compile(r"^\|\s*\S+\s+(CRITICAL|HIGH|MEDIUM|LOW|INFO)\s*\|\s*`([^`]*)`\s*\|[^|]*\|"
                 r"\s*`([^`]*)`\s*\|\s*([^|]*?)\s*\|")
NONE_NEW = "✅ **No new risky cryptography introduced by this PR.**"
LIBRARIES = re.compile(r"📚 (\d+) cryptography librar")
POLICY = "⚖️"
NOT_INSPECTED = "not inspected"
CHECK_WORKFLOW = "Zagware CBOM scan"
CONCLUSIONS = {"SUCCESS": "pass", "FAILURE": "fail"}


def cbom_section(body: str) -> str | None:
    start = body.find(CBOM_HEADING)
    if start < 0:
        return None
    end = len(body)
    for marker in SECTION_ENDS:
        i = body.find(marker, start)
        if i >= 0:
            end = min(end, i)
    return body[start:end]


def parse_rows(section: str) -> list[tuple]:
    rows = []
    for line in section.splitlines():
        m = ROW.match(line)
        if m:
            sev, asset, path, where = m.groups()
            rows.append((sev, asset, path, int(where) if where.isdigit() else None))
    return sorted(rows, key=repr)


def check_conclusion(rollup: list[dict]) -> str:
    runs = [r for r in rollup or [] if r.get("workflowName") == CHECK_WORKFLOW and r.get("name") == "scan"]
    if not runs:
        return "missing"
    run = max(runs, key=lambda r: r.get("startedAt") or "")
    if run.get("status") != "COMPLETED":
        return (run.get("status") or "pending").lower()
    return CONCLUSIONS.get(run.get("conclusion") or "", (run.get("conclusion") or "unknown").lower())


def evaluate(scenario: dict, pr: dict) -> tuple[str, list, list[str]]:
    """(observed check, observed rows, problems) for one PR's `gh pr view` JSON."""
    problems = []
    if pr.get("headRefName") != scenario["branch"]:
        problems.append(f"PR head is {pr.get('headRefName')!r}, scenario says {scenario['branch']!r}")
    check = check_conclusion(pr.get("statusCheckRollup") or [])
    if check != scenario["check"]:
        problems.append(f"check {check}, expected {scenario['check']}")
    bodies = [c["body"] for c in pr.get("comments") or [] if MARKER in c.get("body", "")]
    section = cbom_section(bodies[-1]) if bodies else None
    if section is None:
        problems.append("no Zagware comment with a CBOM section")
        return check, [], problems

    rows = parse_rows(section)
    expected = sorted(((r["severity"], r["asset"], r["file"], r.get("line")) for r in scenario["new"]), key=repr)
    for row in sorted(set(expected) - set(rows), key=repr):
        problems.append(f"missing row {fmt(row)}")
    for row in sorted(set(rows) - set(expected), key=repr):
        problems.append(f"unexpected row {fmt(row)}")
    if len(rows) != len(expected) and set(rows) == set(expected):
        problems.append(f"{len(rows)} rows, expected {len(expected)}")

    if (NONE_NEW in section) != scenario["none_new"]:
        problems.append(f"'No new risky cryptography' line {'missing' if scenario['none_new'] else 'present'}")

    policy_lines = [line for line in section.splitlines() if POLICY in line]
    want_policy = scenario.get("policy_line")
    if want_policy is None and policy_lines:
        problems.append(f"unexpected policy line: {policy_lines[0]}")
    elif want_policy is not None and not any(want_policy in line for line in policy_lines):
        problems.append(f"policy line containing {want_policy!r} missing")

    libraries = LIBRARIES.search(section)
    got_libraries = int(libraries.group(1)) if libraries else None
    if got_libraries != scenario.get("libraries"):
        problems.append(f"libraries {got_libraries}, expected {scenario.get('libraries')}")

    want_skipped = scenario.get("not_inspected")
    has_note = NOT_INSPECTED in section.lower()
    if not want_skipped and has_note:
        problems.append("unexpected files-not-inspected note")
    elif want_skipped:
        note = section[section.lower().find(NOT_INSPECTED):] if has_note else ""
        for path in want_skipped:
            if path not in note:
                problems.append(f"{path} not listed as not inspected")
    return check, rows, problems


def fmt(row: tuple) -> str:
    sev, asset, path, line = row
    return f"{sev} {asset} {path}:{line if line is not None else '—'}"


def fetch(repo: str, number: int) -> dict:
    out = subprocess.run(
        ["gh", "pr", "view", str(number), "-R", repo, "--json", "headRefName,comments,statusCheckRollup"],
        capture_output=True, text=True)
    if out.returncode != 0:
        return {"error": out.stderr.strip() or f"gh exited {out.returncode}"}
    return json.loads(out.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pr", type=int, action="append", help="check only this PR (repeatable)")
    ap.add_argument("--repo", default="zagware/cbom-demo")
    ap.add_argument("--scenarios", type=Path, default=Path(__file__).resolve().parent.parent / "scenarios.json")
    args = ap.parse_args()

    scenarios = json.loads(args.scenarios.read_text(encoding="utf-8"))
    if args.pr:
        unknown = set(args.pr) - {s["pr"] for s in scenarios}
        if unknown:
            print(f"no scenario for PR {', '.join(map(str, sorted(unknown)))}", file=sys.stderr)
            return 2
        scenarios = [s for s in scenarios if s["pr"] in args.pr]

    with ThreadPoolExecutor(max_workers=8) as pool:
        prs = list(pool.map(lambda s: fetch(args.repo, s["pr"]), scenarios))

    failures = 0
    print(f"{'PR':>4}  {'branch':<40} {'check':<11} {'rows':<7} result")
    details = []
    for scenario, pr in zip(scenarios, prs):
        if "error" in pr:
            check, rows, problems = "?", [], [pr["error"]]
        else:
            check, rows, problems = evaluate(scenario, pr)
        failures += bool(problems)
        mark = "OK" if not problems else "MISMATCH"
        print(f"{scenario['pr']:>4}  {scenario['branch']:<40} {scenario['check'] + '/' + check:<11} "
              f"{str(len(scenario['new'])) + '/' + str(len(rows)):<7} {mark}"
              + (f" (needs {scenario['needs']})" if problems and scenario.get("needs") else ""))
        details += [f"#{scenario['pr']}: {p}" for p in problems]
    if details:
        print("\nMismatches (expected/observed):")
        print("\n".join(f"  {d}" for d in details))
    print(f"\n{len(scenarios) - failures}/{len(scenarios)} PRs match their scenario.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
