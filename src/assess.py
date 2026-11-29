"""
Run the control catalog against the evidence, score risk, and produce the three
artifacts a GRC function actually hands over: a control assessment, a risk
register, and a POA&M.

Also scores itself. Because the evidence generator labels every planted failure,
each test can be measured for precision and recall instead of being assumed
correct — the same discipline a detection engineer applies to a rule.
"""

import csv
import json
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

from controls import CATALOG, TODAY
from naive import NAIVE

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"
RESULTS.mkdir(exist_ok=True)

# A fully effective control is credited with removing 80% of inherent risk.
# Nothing removes 100% — residual risk never reaches zero, which is the point
# of the term.
MAX_RISK_REDUCTION = 0.80


def load_evidence():
    ev = {}
    for name in ("identities", "storage", "log_sources", "endpoints",
                 "vendors", "policies", "backups"):
        ev[name] = json.loads((DATA / f"{name}.json").read_text())
    return ev


def band(score):
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 6:
        return "Moderate"
    return "Low"


def assess(ev):
    rows = []
    for ctl in CATALOG:
        findings, population = ctl["test"](ev)
        failed = len(findings)
        failure_rate = (failed / population) if population else 0.0
        effectiveness = 1.0 - failure_rate

        inherent = ctl["impact"] * ctl["likelihood"]
        residual = inherent * (1 - effectiveness * MAX_RISK_REDUCTION)

        if failed == 0:
            status = "Satisfied"
        elif failure_rate >= 0.5:
            status = "Not Satisfied"
        else:
            status = "Partially Satisfied"

        rows.append({
            "control_id": ctl["id"],
            "function": ctl["function"],
            "category": ctl["category"],
            "title": ctl["title"],
            "nist_800_53": ctl["nist_800_53"],
            "iso_27001": ctl["iso_27001"],
            "status": status,
            "population": population,
            "failed": failed,
            "failure_rate": round(failure_rate, 4),
            "effectiveness_pct": round(effectiveness * 100, 1),
            "impact": ctl["impact"],
            "likelihood": ctl["likelihood"],
            "inherent_risk": inherent,
            "inherent_band": band(inherent),
            "residual_risk": round(residual, 1),
            "residual_band": band(residual),
            "owner": ctl["owner"],
            "sla_days": ctl["sla_days"],
            "remediation": ctl["remediation"],
            "findings": findings,
        })
    return rows


def risk_register(rows):
    reg = []
    for r in rows:
        if r["failed"] == 0:
            continue
        reg.append({
            "risk_id": f"R-{r['control_id'].replace('.', '').replace('-', '')}",
            "control_id": r["control_id"],
            "function": r["function"],
            "risk_statement": _risk_statement(r),
            "affected_entities": r["failed"],
            "population": r["population"],
            "inherent_risk": r["inherent_risk"],
            "inherent_band": r["inherent_band"],
            "residual_risk": r["residual_risk"],
            "residual_band": r["residual_band"],
            "treatment": "Mitigate",
            "owner": r["owner"],
        })
    reg.sort(key=lambda x: -x["residual_risk"])
    return reg


def _risk_statement(r):
    noun = {
        "PR.AA-03": "privileged accounts protected only by phishing-susceptible factors could be "
                    "taken over, giving an attacker tenant-wide administrative access",
        "PR.AA-05": "accounts belonging to departed staff remain usable, leaving credentials "
                    "outside the organization's control",
        "PR.DS-01": "regulated data stored without encryption at rest would be readable in full "
                    "if the underlying store or a backup were exposed",
        "PR.DS-02": "publicly reachable storage without access logging means unauthorized reads "
                    "cannot be detected or scoped after the fact",
        "DE.CM-01": "log sources absent from the SIEM create blind spots where attacker activity "
                    "generates no alert and no evidence for investigation",
        "PR.PS-02": "endpoints carrying unpatched critical vulnerabilities past SLA are "
                    "exploitable by commodity tooling",
        "PR.PS-05": "endpoints without EDR provide neither prevention nor the telemetry needed "
                    "to investigate an incident on that host",
        "GV.SC-04": "critical suppliers operating without current assurance may hold company and "
                    "employee data under unverified controls",
        "GV.PO-02": "policies past review may no longer reflect the environment, undermining "
                    "enforceability and audit defensibility",
        "RC.RP-01": "backups that have never been restore-tested may not meet recovery "
                    "objectives, which would only be discovered during an actual outage",
    }[r["control_id"]]
    return f"{r['failed']} of {r['population']} items fail {r['control_id']}: {noun}."


def poam(rows):
    items = []
    n = 0
    for r in sorted(rows, key=lambda x: -x["residual_risk"]):
        if r["failed"] == 0:
            continue
        n += 1
        due = TODAY + timedelta(days=r["sla_days"])
        items.append({
            "poam_id": f"POAM-{n:03d}",
            "weakness": f"{r['control_id']} — {r['title']}",
            "weakness_detail": f"{r['failed']} of {r['population']} assessed items failed.",
            "source": "Internal automated control assessment",
            "identified": TODAY.isoformat(),
            "severity": r["residual_band"],
            "owner": r["owner"],
            "remediation": r["remediation"],
            "milestones": _milestones(r, due),
            "scheduled_completion": due.isoformat(),
            "status": "Open",
            "example_entities": [f["label"] for f in r["findings"][:3]],
        })
    return items


def _milestones(r, due):
    span = r["sla_days"]
    return [
        {"milestone": "Validate findings with the control owner",
         "date": (TODAY + timedelta(days=max(2, span // 6))).isoformat()},
        {"milestone": "Remediate affected items",
         "date": (TODAY + timedelta(days=max(4, int(span * 0.7)))).isoformat()},
        {"milestone": "Re-test and close",
         "date": due.isoformat()},
    ]


def _expected():
    truth = json.loads((DATA / "ground_truth.json").read_text())
    expected = defaultdict(set)
    for t in truth:
        expected[t["control_id"]].add(t["entity"])
    return expected


def compare_naive(ev, rows):
    """Run the naive variants and measure the cost of the conditions they omit."""
    expected = _expected()
    tuned_by_id = {r["control_id"]: r for r in rows}
    out = []
    for cid, fn in NAIVE.items():
        findings, _ = fn(ev)
        got = {f["entity"] for f in findings}
        want = expected.get(cid, set())
        tuned = tuned_by_id[cid]
        tuned_got = {f["entity"] for f in tuned["findings"]}
        out.append({
            "control_id": cid,
            "naive_alerts": len(got),
            "naive_false_positives": len(got - want),
            "naive_precision": round(len(got & want) / len(got), 3) if got else 1.0,
            "tuned_alerts": len(tuned_got),
            "tuned_false_positives": len(tuned_got - want),
            "tuned_precision": round(len(tuned_got & want) / len(tuned_got), 3)
                               if tuned_got else 1.0,
            "condition_added": NAIVE[cid].__doc__.strip().splitlines()[0],
        })
    out.sort(key=lambda x: -x["naive_false_positives"])
    return out


def validate(rows):
    """Score each test against the planted ground truth."""
    expected = _expected()

    report = []
    for r in rows:
        got = {f["entity"] for f in r["findings"]}
        want = expected.get(r["control_id"], set())
        tp = len(got & want)
        fp = len(got - want)
        fn = len(want - got)
        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 1.0
        report.append({
            "control_id": r["control_id"],
            "expected": len(want),
            "detected": len(got),
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": round(precision, 3),
            "recall": round(recall, 3),
        })
    return report


def main():
    ev = load_evidence()
    scope = json.loads((DATA / "scope.json").read_text())

    rows = assess(ev)
    reg = risk_register(rows)
    plan = poam(rows)
    val = validate(rows)
    naive_cmp = compare_naive(ev, rows)

    total_findings = sum(r["failed"] for r in rows)
    total_population = sum(r["population"] for r in rows)
    satisfied = sum(1 for r in rows if r["status"] == "Satisfied")
    inherent_total = sum(r["inherent_risk"] for r in rows)
    residual_total = sum(r["residual_risk"] for r in rows)

    by_function = defaultdict(lambda: {"controls": 0, "satisfied": 0, "residual": 0.0})
    for r in rows:
        f = by_function[r["function"]]
        f["controls"] += 1
        f["satisfied"] += 1 if r["status"] == "Satisfied" else 0
        f["residual"] += r["residual_risk"]
    for f in by_function.values():
        f["residual"] = round(f["residual"], 1)

    summary = {
        "organization": scope["organization"],
        "as_of": scope["as_of"],
        "controls_assessed": len(rows),
        "controls_satisfied": satisfied,
        "items_tested": total_population,
        "findings": total_findings,
        "inherent_risk_total": inherent_total,
        "residual_risk_total": round(residual_total, 1),
        "risk_reduction_pct": round((1 - residual_total / inherent_total) * 100, 1),
        "poam_items": len(plan),
        "by_function": dict(by_function),
        "validation": {
            "precision": round(
                sum(v["true_positives"] for v in val)
                / max(1, sum(v["true_positives"] + v["false_positives"] for v in val)), 3),
            "recall": round(
                sum(v["true_positives"] for v in val)
                / max(1, sum(v["true_positives"] + v["false_negatives"] for v in val)), 3),
            "planted": scope["planted_findings"],
        },
        "naive_comparison": {
            "naive_alerts": sum(n["naive_alerts"] for n in naive_cmp),
            "naive_false_positives": sum(n["naive_false_positives"] for n in naive_cmp),
            "tuned_alerts": sum(n["tuned_alerts"] for n in naive_cmp),
            "tuned_false_positives": sum(n["tuned_false_positives"] for n in naive_cmp),
        },
    }
    nc = summary["naive_comparison"]
    nc["naive_precision"] = round(
        (nc["naive_alerts"] - nc["naive_false_positives"]) / max(1, nc["naive_alerts"]), 3)
    nc["tuned_precision"] = round(
        (nc["tuned_alerts"] - nc["tuned_false_positives"]) / max(1, nc["tuned_alerts"]), 3)

    out = {
        "summary": summary,
        "controls": rows,
        "risk_register": reg,
        "poam": plan,
        "validation": val,
        "naive_comparison": naive_cmp,
    }
    (RESULTS / "assessment.json").write_text(json.dumps(out, indent=2))

    with open(RESULTS / "risk_register.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(reg[0].keys()))
        w.writeheader()
        w.writerows(reg)

    with open(RESULTS / "poam.csv", "w", newline="") as fh:
        cols = ["poam_id", "weakness", "weakness_detail", "source", "identified",
                "severity", "owner", "remediation", "scheduled_completion", "status"]
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(plan)

    # Dashboard payload
    (ROOT / "dashboard").mkdir(exist_ok=True)
    (ROOT / "dashboard" / "data.js").write_text(
        "window.ASSESSMENT = " + json.dumps(out) + ";\n")

    # ------------------------------------------------------------------
    print(f"{summary['organization']} — control assessment as of {summary['as_of']}\n")
    print(f"{'Control':<11} {'Status':<21} {'Fail/Pop':>10} {'Eff%':>7} "
          f"{'Inherent':>9} {'Residual':>9}")
    print("-" * 72)
    for r in rows:
        print(f"{r['control_id']:<11} {r['status']:<21} "
              f"{str(r['failed']) + '/' + str(r['population']):>10} "
              f"{r['effectiveness_pct']:>7} {r['inherent_risk']:>9} {r['residual_risk']:>9}")
    print("-" * 72)
    print(f"{satisfied}/{len(rows)} controls satisfied · {total_findings} findings "
          f"across {total_population} items tested")
    print(f"Inherent risk {inherent_total} → residual {round(residual_total,1)} "
          f"({summary['risk_reduction_pct']}% reduction)")
    print(f"POA&M items: {len(plan)}")
    print(f"\nSelf-validation vs planted ground truth: "
          f"precision {summary['validation']['precision']}, "
          f"recall {summary['validation']['recall']} "
          f"({summary['validation']['planted']} planted findings)")
    bad = [v for v in val if v["false_positives"] or v["false_negatives"]]
    if bad:
        print("\nTests not matching ground truth exactly:")
        for v in bad:
            print(f"  {v['control_id']}: +{v['false_positives']} FP / "
                  f"-{v['false_negatives']} FN")

    print(f"\nNaive vs tuned checks (the five with benign look-alikes):")
    print(f"{'Control':<11} {'Naive':>7} {'FP':>5} {'Prec':>7}   "
          f"{'Tuned':>7} {'FP':>5} {'Prec':>7}")
    print("-" * 60)
    for n in naive_cmp:
        print(f"{n['control_id']:<11} {n['naive_alerts']:>7} {n['naive_false_positives']:>5} "
              f"{n['naive_precision']:>7}   {n['tuned_alerts']:>7} "
              f"{n['tuned_false_positives']:>5} {n['tuned_precision']:>7}")
    print("-" * 60)
    print(f"{'TOTAL':<11} {nc['naive_alerts']:>7} {nc['naive_false_positives']:>5} "
          f"{nc['naive_precision']:>7}   {nc['tuned_alerts']:>7} "
          f"{nc['tuned_false_positives']:>5} {nc['tuned_precision']:>7}")


if __name__ == "__main__":
    main()
