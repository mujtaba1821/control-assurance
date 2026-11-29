"""
Synthetic control evidence generator.

Builds a plausible mid-size company's security posture across identity, cloud,
endpoints, logging, vendors and policy — with ground-truth control failures
injected and labeled, so the assessment in assess.py can be scored.

Org: Northwind Freight Systems (fictional). 340 employees, AWS + Entra ID + M365.
All IPs from reserved ranges. No real company, person or host is implicated.
"""

import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

SEED = 20261128
random.seed(SEED)

DATA = Path(__file__).resolve().parent.parent / "data"
DATA.mkdir(exist_ok=True)

TODAY = date(2026, 11, 28)
ORG = "Northwind Freight Systems"

DEPARTMENTS = [
    ("Operations", 96), ("Warehouse", 71), ("Finance", 28), ("Sales", 44),
    ("Engineering", 39), ("IT", 22), ("HR", 15), ("Executive", 9),
    ("Legal", 8), ("Security", 8),
]

PRIVILEGED_ROLES = [
    "Global Administrator", "Privileged Role Administrator", "Security Administrator",
    "Exchange Administrator", "AWS OrganizationAccountAccessRole", "Billing Administrator",
]

# ---------------------------------------------------------------------------
# Ground truth: the control failures we deliberately plant.
# Each entry is (control_id, how many instances, a one-line description).
# assess.py must find exactly these.
# ---------------------------------------------------------------------------
PLANTED = {
    "PR.AA-03": "Privileged accounts without phishing-resistant MFA",
    "PR.AA-05": "Terminated staff whose accounts remain enabled",
    "PR.DS-01": "Unencrypted storage holding regulated data",
    "PR.DS-02": "Public-facing storage with no access logging",
    "DE.CM-01": "Log sources not forwarded to the SIEM",
    "PR.PS-02": "Endpoints missing critical patches past SLA",
    "PR.PS-05": "Endpoints without EDR deployed",
    "GV.SC-04": "Critical vendors with a stale or missing risk assessment",
    "GV.PO-02": "Policies past their annual review date",
    "RC.RP-01": "Backups never restore-tested",
}


def _d(days_ago):
    return (TODAY - timedelta(days=days_ago)).isoformat()


# ---------------------------------------------------------------------------
# Identities
# ---------------------------------------------------------------------------
def build_identities():
    first = ["Dana", "Marcus", "Priya", "Tomas", "Aisha", "Grant", "Noor", "Elena",
             "Kofi", "Ruth", "Hector", "Mei", "Samir", "Bianca", "Omar", "Lena",
             "Victor", "Nadia", "Ike", "Rosa", "Theo", "Yara", "Paulo", "Ingrid"]
    last = ["Okafor", "Lindqvist", "Raman", "Vasquez", "Bello", "Hale", "Haddad",
            "Petrova", "Mensah", "Calloway", "Duarte", "Zhang", "Nasser", "Ferreira",
            "Qureshi", "Novak", "Ibarra", "Kaur", "Brennan", "Mwangi"]

    users = []
    uid = 1000
    for dept, count in DEPARTMENTS:
        for _ in range(count):
            uid += 1
            name = f"{random.choice(first)} {random.choice(last)}"
            privileged = dept in ("IT", "Security", "Executive") and random.random() < 0.45
            users.append({
                "user_id": f"U{uid}",
                "display_name": name,
                "department": dept,
                "privileged": privileged,
                "roles": random.sample(PRIVILEGED_ROLES, random.randint(1, 2)) if privileged else [],
                "account_enabled": True,
                "mfa_method": "authenticator_app" if random.random() < 0.88 else "sms",
                "hire_date": _d(random.randint(40, 2900)),
                "termination_date": None,
                "last_sign_in": _d(random.randint(0, 9)),
                "service_account": False,
            })

    # Service accounts — realistic, mostly fine
    for i, purpose in enumerate(["wms-sync", "edi-gateway", "backup-agent", "scanner-smtp",
                                 "billing-etl", "monitoring-ro"], start=1):
        users.append({
            "user_id": f"SVC{i:03d}",
            "display_name": f"svc-{purpose}",
            "department": "IT",
            "privileged": purpose in ("backup-agent", "billing-etl"),
            "roles": ["AWS OrganizationAccountAccessRole"] if purpose == "backup-agent" else [],
            "account_enabled": True,
            "mfa_method": "none",            # service accounts legitimately have no MFA
            "hire_date": _d(random.randint(400, 1800)),
            "termination_date": None,
            "last_sign_in": _d(random.randint(0, 2)),
            "service_account": True,
        })

    # --- PLANT PR.AA-03: privileged humans on weak or absent MFA (7 instances)
    privs = [u for u in users if u["privileged"] and not u["service_account"]]
    for u in random.sample(privs, 7):
        u["mfa_method"] = random.choice(["sms", "none", "sms"])
        u["_planted"] = "PR.AA-03"

    # --- PLANT PR.AA-05: terminated but still enabled (5 instances)
    actives = [u for u in users if not u["service_account"] and "_planted" not in u]
    for u in random.sample(actives, 5):
        u["termination_date"] = _d(random.randint(14, 160))
        u["account_enabled"] = True
        u["last_sign_in"] = _d(random.randint(0, 12))
        u["_planted"] = "PR.AA-05"

    # Correctly offboarded staff — the benign version of the same pattern.
    # These must NOT be flagged. This is what separates a real check from a naive one.
    for u in random.sample([x for x in users if "_planted" not in x and not x["service_account"]], 23):
        u["termination_date"] = _d(random.randint(20, 500))
        u["account_enabled"] = False
        u["last_sign_in"] = _d(random.randint(25, 520))

    return users


# ---------------------------------------------------------------------------
# Cloud storage
# ---------------------------------------------------------------------------
def build_storage():
    kinds = [
        ("aws_s3", "s3://nfs-{}"),
        ("azure_blob", "https://nfs{}.blob.core.windows.net"),
    ]
    purposes = ["bol-archive", "pod-images", "edi-dropbox", "invoices", "telematics",
                "driver-records", "customs-docs", "backups", "web-assets", "logs-raw",
                "claims", "fuel-cards", "payroll-exports", "route-plans", "tms-exports",
                "dashcam-clips", "maintenance", "terminal-cctv", "vendor-portal", "marketing"]

    buckets = []
    for i, p in enumerate(purposes):
        kind, tmpl = kinds[i % 2]
        regulated = p in ("driver-records", "payroll-exports", "claims", "customs-docs",
                          "invoices", "fuel-cards")
        buckets.append({
            "resource_id": tmpl.format(p.replace("-", "")),
            "name": p,
            "platform": kind,
            "data_classification": "regulated" if regulated else "internal",
            "encrypted_at_rest": True,
            "encryption_type": "aws:kms" if kind == "aws_s3" else "customer_managed_key",
            "public_access": False,
            "access_logging": True,
            "created": _d(random.randint(120, 1600)),
        })

    # --- PLANT PR.DS-01: regulated data unencrypted (3 instances)
    reg = [b for b in buckets if b["data_classification"] == "regulated"]
    for b in random.sample(reg, 3):
        b["encrypted_at_rest"] = False
        b["encryption_type"] = "none"
        b["_planted"] = "PR.DS-01"

    # --- PLANT PR.DS-02: public with no access logging (2 instances)
    for b in random.sample([x for x in buckets if "_planted" not in x], 2):
        b["public_access"] = True
        b["access_logging"] = False
        b["_planted"] = "PR.DS-02"

    # Benign public bucket WITH logging — static web assets. Must not be flagged
    # by PR.DS-02 (public alone is not a finding; public + unlogged is).
    web = next(b for b in buckets if b["name"] == "web-assets")
    if "_planted" not in web:
        web["public_access"] = True
        web["access_logging"] = True

    return buckets


# ---------------------------------------------------------------------------
# Logging / SIEM coverage
# ---------------------------------------------------------------------------
def build_log_sources():
    sources = [
        ("entra-signin", "identity", 365), ("entra-audit", "identity", 365),
        ("aws-cloudtrail", "cloud", 400), ("aws-guardduty", "cloud", 365),
        ("m365-unified-audit", "saas", 180), ("edr-telemetry", "endpoint", 90),
        ("firewall-edge", "network", 90), ("vpn-gateway", "network", 90),
        ("wms-application", "application", 30), ("tms-application", "application", 30),
        ("dns-resolver", "network", 60), ("okta-system", "identity", 365),
        ("backup-agent", "infrastructure", 90), ("terminal-badge", "physical", 180),
    ]
    out = []
    for name, cat, retention in sources:
        out.append({
            "source": name,
            "category": cat,
            "forwarded_to_siem": True,
            "retention_days": retention,
            "last_event_received": _d(0),
        })

    # --- PLANT DE.CM-01: sources not reaching the SIEM (4 instances)
    for s in random.sample(out, 4):
        s["forwarded_to_siem"] = False
        s["last_event_received"] = _d(random.randint(31, 240))
        s["_planted"] = "DE.CM-01"

    return out


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
def build_endpoints(n=312):
    oses = ["Windows 11 23H2", "Windows 11 24H2", "macOS 15.2", "macOS 14.7",
            "Windows Server 2022", "Ubuntu 24.04 LTS"]
    eps = []
    for i in range(n):
        eps.append({
            "asset_id": f"NFS-{3000+i}",
            "os": random.choice(oses),
            "edr_installed": True,
            "edr_healthy": True,
            "disk_encrypted": True,
            "critical_patches_missing": 0,
            "days_since_patch": random.randint(1, 27),
            "owner_department": random.choice([d for d, _ in DEPARTMENTS]),
        })

    # --- PLANT PR.PS-02: critical patches past the 30-day SLA (18 instances)
    for e in random.sample(eps, 18):
        e["critical_patches_missing"] = random.randint(1, 6)
        e["days_since_patch"] = random.randint(34, 190)
        e["_planted"] = "PR.PS-02"

    # --- PLANT PR.PS-05: no EDR (6 instances)
    for e in random.sample([x for x in eps if "_planted" not in x], 6):
        e["edr_installed"] = False
        e["edr_healthy"] = False
        e["_planted"] = "PR.PS-05"

    # Benign: EDR installed but briefly unhealthy on a handful — agent restarting.
    # Flagged at a lower severity, not as a missing-EDR finding.
    for e in random.sample([x for x in eps if "_planted" not in x], 9):
        e["edr_healthy"] = False

    return eps


# ---------------------------------------------------------------------------
# Third parties
# ---------------------------------------------------------------------------
def build_vendors():
    names = [
        ("Cascade Telematics", "critical", "fleet GPS + driver telemetry"),
        ("Harbor Payroll Services", "critical", "payroll processing"),
        ("Rail Interchange EDI", "critical", "EDI transactions with rail partners"),
        ("Northline Fuel Cards", "high", "fuel card issuance"),
        ("Atlas Claims Administration", "critical", "cargo claims handling"),
        ("Brightwell HRIS", "high", "HR information system"),
        ("Summit Document Imaging", "moderate", "BOL/POD scanning"),
        ("Keystone Facilities", "low", "terminal janitorial"),
        ("Lakeshore Freight Brokers", "moderate", "load brokerage"),
        ("Pinnacle Cloud Hosting", "critical", "colocation + hosting"),
        ("Verity Background Checks", "high", "driver screening"),
        ("Orchard Marketing Group", "low", "website and campaigns"),
    ]
    vendors = []
    for n, tier, svc in names:
        vendors.append({
            "vendor": n,
            "criticality": tier,
            "service": svc,
            "last_assessment": _d(random.randint(30, 300)),
            "soc2_on_file": tier in ("critical", "high"),
            "dpa_signed": True,
            "has_data_access": tier in ("critical", "high"),
        })

    # --- PLANT GV.SC-04: critical/high vendors with stale or missing assessment (4)
    sensitive = [v for v in vendors if v["criticality"] in ("critical", "high")]
    for v in random.sample(sensitive, 4):
        v["last_assessment"] = _d(random.randint(400, 1100))
        v["soc2_on_file"] = random.choice([False, True])
        v["_planted"] = "GV.SC-04"

    # Benign: a low-criticality vendor with an old assessment. Not a finding —
    # the policy only requires annual review for critical/high.
    low = next(v for v in vendors if v["criticality"] == "low")
    low["last_assessment"] = _d(900)

    return vendors


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------
def build_policies():
    titles = [
        "Information Security Policy", "Acceptable Use Policy", "Access Control Policy",
        "Incident Response Plan", "Business Continuity Plan", "Data Classification Standard",
        "Vendor Risk Management Policy", "Change Management Policy",
        "Secure Development Standard", "Backup and Recovery Standard",
        "Remote Access Policy", "Asset Management Policy",
    ]
    pols = []
    for t in titles:
        pols.append({
            "policy": t,
            "owner": random.choice(["CISO", "IT Director", "General Counsel", "VP Operations"]),
            "last_reviewed": _d(random.randint(30, 330)),
            "approved": True,
            "review_cycle_days": 365,
        })

    # --- PLANT GV.PO-02: past annual review (3 instances)
    for p in random.sample(pols, 3):
        p["last_reviewed"] = _d(random.randint(400, 900))
        p["_planted"] = "GV.PO-02"

    return pols


# ---------------------------------------------------------------------------
# Backups
# ---------------------------------------------------------------------------
def build_backups():
    systems = ["WMS primary DB", "TMS primary DB", "Finance ERP", "File server",
               "Entra ID config", "EDI message store", "Driver records archive",
               "Email archive", "Telematics warehouse"]
    out = []
    for s in systems:
        out.append({
            "system": s,
            "backup_enabled": True,
            "frequency": random.choice(["hourly", "daily", "daily"]),
            "offsite_copy": True,
            "immutable": random.random() < 0.7,
            "last_restore_test": _d(random.randint(20, 170)),
        })

    # --- PLANT RC.RP-01: never restore-tested (3 instances)
    for b in random.sample(out, 3):
        b["last_restore_test"] = None
        b["_planted"] = "RC.RP-01"

    return out


# ---------------------------------------------------------------------------
def main():
    artifacts = {
        "identities.json": build_identities(),
        "storage.json": build_storage(),
        "log_sources.json": build_log_sources(),
        "endpoints.json": build_endpoints(),
        "vendors.json": build_vendors(),
        "policies.json": build_policies(),
        "backups.json": build_backups(),
    }

    truth = []
    for fname, rows in artifacts.items():
        (DATA / fname).write_text(json.dumps(rows, indent=2))
        for r in rows:
            if "_planted" in r:
                truth.append({
                    "control_id": r["_planted"],
                    "evidence_source": fname.replace(".json", ""),
                    "entity": r.get("user_id") or r.get("resource_id") or r.get("asset_id")
                              or r.get("source") or r.get("vendor") or r.get("policy")
                              or r.get("system"),
                })

    (DATA / "ground_truth.json").write_text(json.dumps(truth, indent=2))

    meta = {
        "organization": ORG,
        "as_of": TODAY.isoformat(),
        "seed": SEED,
        "employee_count": sum(c for _, c in DEPARTMENTS),
        "planted_controls": PLANTED,
        "planted_findings": len(truth),
    }
    (DATA / "scope.json").write_text(json.dumps(meta, indent=2))

    with open(DATA / "ground_truth.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["control_id", "evidence_source", "entity"])
        w.writeheader()
        w.writerows(truth)

    print(f"{ORG} — evidence generated as of {TODAY}")
    for fname, rows in artifacts.items():
        print(f"  {fname:<20} {len(rows):>5} records")
    print(f"  ground truth         {len(truth):>5} planted findings "
          f"across {len({t['control_id'] for t in truth})} controls")


if __name__ == "__main__":
    main()
