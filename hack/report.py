#!/usr/bin/env python3
"""Write the milestone reports from the raw results of verify.sh.

report.py <directory with results.tsv, runs.tsv and performance-<profile>.md>

Every number in a report comes from these files. A test that is missing from them is
shown as missing. The hand-written part of a report, below the marker, is kept.
"""
import collections
import pathlib
import re
import sys

MARK = "<!-- Written by hand from here on. -->"
ROOT = pathlib.Path(__file__).resolve().parent.parent
S, H = "TestServer/", "TestServer/Hold/"
# Milestone: title, and the tests that belong to it (as prefixes).
MILESTONES = {
    "M1": ("Standalone agent", ["TestRules", "TestHostnames", "TestAcrossNodes", "TestDeniedNeverArrives", "TestPermissiveOnlyObserves", "TestProbesNeedNoRules", "TestFirstPacket",
                                "TestRuleChanges", "TestNodeUntouchedInPod", "TestMarksCannotForge", "TestRawSocketsCannotSmuggle", "TestRemovedRulesComeBack", "TestLifecycle"]),
    "M2": ("Server and identity", [S + x for x in ("Install", "Import", "Rules", "Hostnames", "AcrossNodes", "DeniedNeverArrives", "FirstPacket", "Inventory", "PushAndHistory", "API",
                                                   "Impostors", "Revoke", "ServerDown", "NetworkCut", "Certificates", "ControllerRestart", "DatabaseConnectionsLost", "DatabaseUnreachable", "DatabaseDown", "ServerRestartKeepsCA", "Uninstall")] + ["TestMulti"]),
    "M3": ("Hold and approve", ["TestServer/Hold"]),
    "M4": ("User interface, login, roles, alerts and MCP", ["TestServer/Access"]),
    "M5": ("Sidecar mode", ["TestSidecar"]),
    "M6": ("Production readiness", ["TestProgram", "TestTrackerInPod", S + "Program", S + "LogExport", S + "SampleClient", S + "RollingRestart", S + "HighAvailability", "TestUpgrade"]),
}
# The acceptance tests of section 15 of the specification, and what proves them.
ACCEPTANCE = [
    ("Restarting the agent does not drop established connections", ["TestLifecycle/AgentRestart", "TestLifecycle/AgentKilled"]),
    ("With the server down, cached rules are still enforced", [S + "ServerDown", S + "NetworkCut", "TestSidecar/ServerDown"]),
    ("An approval releases a waiting connection without an application retry", [H + "ApprovalReleases", "TestSidecar/Hold/ApprovalReleases"]),
    ("A request left for 7 days is still pending, and attempts are still held under it", [H + "SevenDays"]),
    ("An app that timed out connects on its next attempt after approval", [H + "ApprovedAfterTimeout"]),
    ("No held connection receives a reset before a decision", [H + "ApprovalReleases", H + "Ingress", H + "SevenDays"]),
    ("Pending requests survive restarts of the server and the agent", [H + "RestartsKeepRequests"]),
    ("In permissive mode nothing is ever held", [H + "PermissiveNeverHolds", "TestPermissiveOnlyObserves"]),
    ("The full suite passes with no Skaldhall component installed", ["TestLifecycle", "TestServer", "TestSidecar"]),
    ("One hundred replicas calling a new host create one request", [H + "ReplicasMakeOneRequest"]),
    ("Health probes keep working in restrictive mode with no user rules", ["TestProbesNeedNoRules", "TestSidecar/ProbesNeedNoRules"]),
    ("A sidecar cannot read another pod's rules", ["TestSidecar/SeesOnlyItsPod"]),
    ("Uninstalling leaves nothing behind", ["TestLifecycle/Uninstall", S + "Uninstall", "TestSidecar/Uninstall"]),
    ("An alert arrives signed at a webhook and in a Matrix room, and changes nothing", [S + "Access/Alerts"]),
    ("An application connected through MCP gets only what its person allowed", [S + "Access/Browser"]),
    ("Every emitted event validates against the pinned OCSF schema", ["TestLifecycle/EventsMatchTheSchema", "TestSidecar/EventsMatchTheSchema"]),
]


def rows(path):
    return [line.split("\t") for line in path.read_text().splitlines() if line]


def words(name):
    """TestServer/Hold/UDP -> Server / Hold / UDP, words apart."""
    parts = [re.sub(r"^Test", "", p) for p in name.split("/")]
    return " / ".join(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", p).lower() if not p.isupper() else p for p in parts)


def main():
    src = pathlib.Path(sys.argv[1])
    results = collections.defaultdict(collections.Counter)
    for _, profile, state, test, _ in rows(src / "results.tsv"):
        results[test, profile][state] += 1
    runs = rows(src / "runs.tsv")
    rounds = collections.Counter(r[1] for r in runs)
    profiles = [p for p in "flannel ambient cilium multinode multi airgap".split() if rounds[p]]

    def cell(test, profile):
        c = results.get((test, profile))
        if not c:
            return "–"
        bad = c["FAIL"] + c["SKIP"]
        return f"**{bad} not passed**" if bad else f"{c['PASS']} of {rounds[profile]}"

    def table(first, lines):
        out = [f"| {first} | " + " | ".join(profiles) + " |", "|---" * (len(profiles) + 1) + "|"]
        return out + [f"| {name} | " + " | ".join(cell(t, p) for p in profiles) + " |" for name, t in lines]

    tests = sorted({t for t, _ in results}, key=lambda t: t.split("/"))
    common = ["## Runs", "", "Every round starts with a new cluster and ends with its removal and a check that nothing is left. Nothing is retried.",
              "Tests that depend on the CNI, the mesh or the number of nodes run on every profile. The others run on some of them, as `test/e2e/parts.txt` says; – marks those that a profile does not run.", "",
              "| Round | Profile | Result | Tests, with their parts | Time | Versions |", "|---|---|---|---|---|---|"]
    common += ["| " + " | ".join(r) + " |" for r in runs]
    for m, (title, prefixes) in MILESTONES.items():
        mine = [t for t in tests if any(t == p or t.startswith(p + "/") for p in prefixes)]
        shown = [t for t in mine if not re.search(r"/(families|ipv|tcp_|udp_)", t) and t.count("/") <= 2]
        path = ROOT / "docs/reports" / f"{m}.md"
        kept = path.read_text().split(MARK, 1)[1] if path.exists() and MARK in path.read_text() else "\n"
        out = [f"# {m}: {title}", "", "Written by `hack/report.py` from the results of `hack/verify.sh`. A cell says in how many rounds the test passed.", "", *common, "", "## Tests", "",
               *table("Test", [(words(t), t) for t in shown]), "", f"With all parts, this milestone has {len(mine)} results per round over all profiles.", ""]
        path.write_text("\n".join(out) + MARK + kept)
        missing = [p for p in prefixes if not any(t == p or t.startswith(p + "/") for t in tests)]
        print(m, len(mine), "tests", "MISSING: " + ", ".join(missing) if missing else "")
    out = ["# Acceptance tests", "", "The list of section 15 of [SPEC.md](../../SPEC.md), with the tests that prove each point. A cell says in how many rounds the test passed; – means that the profile does not run it.", ""]
    for what, proofs in ACCEPTANCE:
        out += [f"## {what}", "", *table("Test", [(words(t), t) for t in proofs]), ""]
    (ROOT / "docs/reports/acceptance.md").write_text("\n".join(out))
    out = ["# Performance", "", "The targets of section 14 of [SPEC.md](../../SPEC.md), measured by `make perf`. Each part says when. The numbers are indicative only: client, server,",
           "agent, database and Kubernetes share one virtual machine with 4 CPUs and 4 GB of memory. The memory of a sidecar is measured in the test Sidecar / Memory instead.", ""]
    for p in profiles:
        f = src / f"performance-{p}.md"
        if f.exists():
            out += [f"## {p}", "", f.read_text().strip(), ""]
    (ROOT / "docs/reports/performance.md").write_text("\n".join(out))


main()
