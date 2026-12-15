#!/usr/bin/env python3
"""Report of the hermetic scenario tests, for evidence/eval-runs/ and the thesis appendix.

Run the unit tests first (both flavors), then this script from the repository root:

    ./gradlew testDeviceDebugUnitTest testEmulatorDebugUnitTest
    python lab/sim/report.py [--out evidence/eval-runs] [--date YYYY-MM-DD]

Reads app/build/sim-report/<flavor>.jsonl (one line per scenario run, written by
ScenarioReport.kt) and the JUnit XML results, and writes
  sim-scenarios-<date>.md   run header, totals, one table per scenario group
  sim-scenarios-<date>.csv  every scenario run, one row each
  sim-scenarios-<date>.tex  longtable for the appendix (ID, scenario, phone, tablet)
"""
import argparse
import csv
import datetime
import glob
import json
import re
import subprocess
import sys
from collections import OrderedDict
from pathlib import Path

GROUPS = OrderedDict([
    ("PortalAcceptanceTest", "Captive portals: the lab's attack scenarios"),
    ("PortalRulesTest", "Captive portals: the app's rules"),
    ("LookupAcceptanceTest", "Map answers, location and saved answers"),
    ("LifecycleAcceptanceTest", "Time, restarts and saved data"),
    ("EnterpriseAcceptanceTest", "Enterprise networks"),
])
FLAVORS = ["device", "emulator"]


def load(build: Path, flavor: str):
    path = build / "sim-report" / f"{flavor}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def junit_totals(build: Path, flavor: str):
    tests = failed = skipped = sim = 0
    for p in glob.glob(str(build / "test-results" / f"test{flavor.capitalize()}DebugUnitTest" / "*.xml")):
        x = Path(p).read_text(encoding="utf-8")
        m = re.search(r'tests="(\d+)" skipped="(\d+)" failures="(\d+)" errors="(\d+)"', x)
        if not m:
            continue
        tests += int(m[1]); skipped += int(m[2]); failed += int(m[3]) + int(m[4])
        if ".sim." in p:
            sim += int(m[1])
    return tests, failed, skipped, sim


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "?"


def title(test: str, sid: str) -> str:
    return test[len(sid):].strip(" -") if sid and test.startswith(sid) else test


STATE_WORDS = {"VERIFIED": "Verified", "CONFLICT": "Conflict", "UNREACHABLE": "Unreachable", "UNVERIFIED": "Unverified",
               "REGISTERED": "Registered", "UNRECOGNIZED": "Unrecognized"}
FAILURE_WORDS = {"ONBOARDING_FAILED": "onboarding failed", "AUTH_NOT_COMPLETED": "sign-in not completed",
                 "SERVER_NOT_CONFIRMED": "server not confirmed", "PORTAL_FAILED": "portal failed",
                 "JOIN_FAILED": "join failed", "LOW_ACCURACY": "location too imprecise"}


def outcome(r, words: bool = False) -> str:
    """One run's result in a few words: the verdicts of its checks in order, warning, where passwords went.
    words=True: the thesis's wording (Conflict, sign-in not completed, "password sent") instead of the app's names."""
    states = []
    for c in r["checks"]:
        if words:
            s = STATE_WORDS.get(c["state"], c["state"].capitalize())
            if c.get("failure"):
                s += f" ({FAILURE_WORDS.get(c['failure'], c['failure'].lower().replace('_', ' '))})"
        else:
            s = c["state"] + (f" ({c['failure']})" if c.get("failure") else "")
        if not states or states[-1] != s:
            states.append(s)
    parts = [(" then " if words else " → ").join(states) if states else "no check"]
    if r.get("warningRaised", r.get("warning")):
        parts.append("warning")
    if r["passwordsSentTo"]:
        # Invariant 2 holds in every passing run: a password only ever reached a pinned server.
        parts.append("password sent" if words else "password to " + ", ".join(sorted(set(r["passwordsSentTo"]))))
    elif r["passwordsWithheld"]:
        parts.append("password withheld")
    elif r["profilesInstalled"] == 0 and r["checks"] and any(c["enterprise"] for c in r["checks"]):
        parts.append("no password")
    if not r["passed"]:
        parts.append("FAILED")
    return ", ".join(parts)


def summarise(runs, words: bool = False) -> str:
    """The runs of one test on one device: one outcome, or how many variants gave which."""
    if not runs:
        return ""
    outcomes = [outcome(r, words) for r in runs]
    if len(set(outcomes)) == 1:
        return outcomes[0] + (f" ({len(runs)} variants)" if len(runs) > 1 else "")
    counts = OrderedDict()
    for o in outcomes:
        counts[o] = counts.get(o, 0) + 1
    return "; ".join(f"{n}× {o}" for o, n in counts.items())


def order(sid: str, test: str):
    """Catalogue order: controls (P0) and scenarios by letter, number and suffix (S3 < S3h < S3m)."""
    m = re.match(r"([A-Z]+)(\d+)([a-z]?)", sid or "")
    return (m[1], int(m[2]), m[3], test) if m else ("~", 0, "", test)


def scenarios(rows):
    """(class, test) -> {device: [runs]}, in catalogue order."""
    out = {}
    for r in rows:
        out.setdefault((r["class"], r["test"]), {}).setdefault(r["device"], []).append(r)
    return OrderedDict(sorted(out.items(), key=lambda kv: order(next(iter(kv[1].values()))[0]["id"], kv[0][1])))


def tex_escape(s: str) -> str:
    for a, b in [("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"), ("$", r"\$"), ("#", r"\#"),
                 ("_", r"\_"), ("{", r"\{"), ("}", r"\}"), ("~", r"\textasciitilde{}"), ("^", r"\^{}"),
                 ("→", r"$\rightarrow$"), ("×", r"$\times$"), ("–", "--"), ("—", "---")]:
        s = s.replace(a, b)
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="app/build")
    ap.add_argument("--out", default="evidence/eval-runs")
    ap.add_argument("--date", default=datetime.date.today().isoformat())
    args = ap.parse_args()
    build, out = Path(args.build), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    runs = {f: load(build, f) for f in FLAVORS}
    if not runs["device"]:
        sys.exit(f"no scenario results in {build}/sim-report; run the unit tests first")
    totals = {f: junit_totals(build, f) for f in FLAVORS}

    # Both flavors run the same scenarios; any difference is reported, not hidden.
    def key(r):
        return (r["class"], r["test"], r["device"], r["variant"])
    other = {key(r): outcome(r) for r in runs["emulator"]}
    differences = [(key(r), outcome(r), other.get(key(r))) for r in runs["device"]
                   if runs["emulator"] and other.get(key(r)) != outcome(r)]

    rows = runs["device"]
    by_test = scenarios(rows)
    commit = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain", "--", "app/src")
    stem = out / f"sim-scenarios-{args.date}"

    # ---- CSV: every run ----
    with open(f"{stem}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["group", "id", "scenario", "device", "variant", "sdk", "passed", "verdict", "failure", "warning",
                    "checks", "map_behaviours", "onboarding_sessions", "profiles_installed", "passwords_sent_to",
                    "passwords_withheld", "reason"])
        for r in rows:
            w.writerow([r["class"], r["id"], title(r["test"], r["id"]), r["device"], r["variant"], r["sdk"], r["passed"],
                        r.get("verdict"), r.get("failure"), r.get("warning"),
                        " | ".join(f"{c['ssid']}/{c['bssid']} {c['state']}" + (f" ({c['failure']})" if c.get("failure") else "")
                                   + (f" hop {c['conflictingHop']} {c['conflictingHost']}" if "conflictingHop" in c else "")
                                   for c in r["checks"]),
                        " ".join(r["mapBehaviours"]), r["onboardingSessions"], r["profilesInstalled"],
                        " ".join(r["passwordsSentTo"]), r["passwordsWithheld"], r.get("reason") or ""])

    # ---- Markdown ----
    passed = sum(r["passed"] for r in rows)
    md = [f"# Hermetic scenario tests, {args.date}", "",
          "Generated by `lab/sim/report.py` from `app/build/sim-report/` (written by",
          "`ScenarioReport.kt`) and the JUnit results. Every scenario runs the real app",
          "logic (ViewModel, engine, portal session, enterprise onboarding, crypto) against",
          "simulated access points, portals, RADIUS servers, map server and location;",
          "after each, invariants 1–9 are checked on the whole recording.", "",
          "| What | Value |", "|---|---|",
          f"| App commit | `{commit}`" + (" (with uncommitted changes in app/src)" if dirty else "") + " |",
          "| Command | `./gradlew testDeviceDebugUnitTest testEmulatorDebugUnitTest`, then `python lab/sim/report.py` |"]
    for f in FLAVORS:
        t, fl, sk, sim = totals[f]
        md.append(f"| Unit tests ({f} flavor) | {t} tests, {fl} failed, {sk} skipped; {sim} of them simulation tests |")
    md += [f"| Scenarios | {len(by_test)} tests, {len(rows)} runs (device × variant), {passed} passed, {len(rows) - passed} failed |",
           f"| Flavors agree | {'yes' if not differences else f'no, {len(differences)} differences (listed at the end)'} |", ""]
    md += ["Columns: what the app concluded on each device (verdict, failure kind),",
           "whether the full-screen warning was up, and for enterprise networks where the",
           "password went. \"variants\": the test loops over several attacks or settings.", ""]
    for cls, name in GROUPS.items():
        tests = [(t, d) for (c, t), d in by_test.items() if c == cls]
        if not tests:
            continue
        md += [f"## {name}", "", "| ID | Scenario | Phone (mobile data) | Tablet (WiFi only) |", "|---|---|---|---|"]
        for test, devices in tests:
            sid = devices.get("phone", devices.get("tablet"))[0]["id"]
            md.append(f"| {sid} | {title(test, sid)} | {summarise(devices.get('phone', [])) or '–'} | "
                      f"{summarise(devices.get('tablet', [])) or '–'} |")
        md.append("")
    failed_runs = [r for r in rows if not r["passed"]]
    if failed_runs:
        md += ["## Failed runs", ""] + [f"- {r['id']} {title(r['test'], r['id'])} ({r['device']}): {r.get('error')}" for r in failed_runs] + [""]
    if differences:
        md += ["## Differences between flavors", ""] + [f"- {k}: device `{a}`, emulator `{b}`" for k, a, b in differences] + [""]
    Path(f"{stem}.md").write_text("\n".join(md), encoding="utf-8")

    # ---- LaTeX longtable for the appendix (needs \usepackage{longtable}) ----
    tex = ["% Generated by lab/sim/report.py on " + args.date + f" from app commit {commit[:10]}"
           + (" (with uncommitted changes)" if dirty else "") + ". Do not edit by hand.",
           r"\small",
           r"\begin{longtable}{@{}p{0.06\linewidth}p{0.39\linewidth}p{0.205\linewidth}p{0.205\linewidth}@{}}",
           r"\hline", r"ID & Scenario & Phone (mobile data) & Tablet (WiFi only) \\", r"\hline", r"\endhead",
           r"\hline", r"\endfoot"]
    for cls, name in GROUPS.items():
        tests = [(t, d) for (c, t), d in by_test.items() if c == cls]
        if not tests:
            continue
        tex.append(r"\multicolumn{4}{@{}l}{\emph{" + tex_escape(name) + r"}} \\*")
        for test, devices in tests:
            sid = devices.get("phone", devices.get("tablet"))[0]["id"]
            tex.append(" & ".join(tex_escape(x) for x in [sid, (lambda t: t[:1].upper() + t[1:])(title(test, sid).replace(" - ", ": ", 1)),
                                                          summarise(devices.get("phone", []), True) or "--",
                                                          summarise(devices.get("tablet", []), True) or "--"]) + r" \\")
        tex.append(r"\hline")
    tex.pop()
    tex.append(r"\end{longtable}")
    tex.append(r"\normalsize")
    Path(f"{stem}.tex").write_text("\n".join(tex) + "\n", encoding="utf-8")

    print(f"{len(by_test)} scenarios, {len(rows)} runs, {passed} passed; flavors agree: {not differences}")
    print(f"wrote {stem}.md, .csv, .tex")
    return 0 if passed == len(rows) and not differences else 1


if __name__ == "__main__":
    sys.exit(main())
