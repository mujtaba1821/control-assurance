"""
Control catalog.

Each control is a NIST CSF 2.0 subcategory, cross-mapped to NIST SP 800-53 Rev 5
and ISO/IEC 27001:2022 Annex A, with an automated test that runs against the
evidence in data/.

A test returns (findings, population_size). `findings` is a list of dicts naming
the failing entity and why. `population_size` is how many items the test looked
at — needed so a control with 2 failures out of 3 items is not scored the same
as 2 out of 300.
"""

from datetime import date

TODAY = date(2026, 11, 28)


def _days_since(iso):
    if not iso:
        return None
    y, m, d = (int(x) for x in iso.split("-"))
    return (TODAY - date(y, m, d)).days


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_privileged_mfa(ev):
    """Privileged human accounts must use phishing-resistant MFA.

    Service accounts are out of scope — they authenticate non-interactively and
    are governed by credential rotation (PR.AA-01), not by MFA.
    """
    pop = [u for u in ev["identities"]
           if u["privileged"] and not u["service_account"] and u["account_enabled"]]
    out = []
    for u in pop:
        if u["mfa_method"] in ("none", "sms"):
            out.append({
                "entity": u["user_id"],
                "label": f"{u['display_name']} ({u['department']})",
                "detail": f"privileged account using {u['mfa_method']!r}; "
                          f"roles: {', '.join(u['roles']) or 'n/a'}",
            })
    return out, len(pop)


def test_offboarding(ev):
    """Accounts must be disabled when employment ends.

    Only terminated staff are in the population. An enabled account with no
    termination date is a current employee, not a finding.
    """
    pop = [u for u in ev["identities"] if u["termination_date"]]
    out = []
    for u in pop:
        if u["account_enabled"]:
            out.append({
                "entity": u["user_id"],
                "label": u["display_name"],
                "detail": f"terminated {u['termination_date']} "
                          f"({_days_since(u['termination_date'])}d ago), account still enabled, "
                          f"last sign-in {u['last_sign_in']}",
            })
    return out, len(pop)


def test_encryption_at_rest(ev):
    """Storage holding regulated data must be encrypted at rest."""
    pop = [b for b in ev["storage"] if b["data_classification"] == "regulated"]
    out = []
    for b in pop:
        if not b["encrypted_at_rest"]:
            out.append({
                "entity": b["resource_id"],
                "label": b["name"],
                "detail": f"{b['platform']} holding regulated data, encryption: "
                          f"{b['encryption_type']}",
            })
    return out, len(pop)


def test_public_storage_logging(ev):
    """Publicly reachable storage must have access logging enabled.

    Public access is not itself a finding — static web assets are legitimately
    public. Public *without* logging is, because there is then no record of who
    read what.
    """
    pop = [b for b in ev["storage"] if b["public_access"]]
    out = []
    for b in pop:
        if not b["access_logging"]:
            out.append({
                "entity": b["resource_id"],
                "label": b["name"],
                "detail": f"{b['platform']} publicly accessible with access logging disabled "
                          f"({b['data_classification']} data)",
            })
    return out, len(pop)


def test_siem_coverage(ev):
    """In-scope log sources must forward to the SIEM."""
    pop = ev["log_sources"]
    out = []
    for s in pop:
        if not s["forwarded_to_siem"]:
            gap = _days_since(s["last_event_received"])
            out.append({
                "entity": s["source"],
                "label": f"{s['source']} ({s['category']})",
                "detail": f"not forwarding to SIEM; last event {gap}d ago, "
                          f"retention {s['retention_days']}d",
            })
    return out, len(pop)


def test_patch_sla(ev):
    """Critical patches must be applied within 30 days."""
    pop = ev["endpoints"]
    out = []
    for e in pop:
        if e["critical_patches_missing"] > 0 and e["days_since_patch"] > 30:
            out.append({
                "entity": e["asset_id"],
                "label": f"{e['asset_id']} ({e['os']})",
                "detail": f"{e['critical_patches_missing']} critical patches outstanding, "
                          f"{e['days_since_patch']}d since last patch "
                          f"(SLA 30d, {e['owner_department']})",
            })
    return out, len(pop)


def test_edr_coverage(ev):
    """Every managed endpoint must have EDR installed.

    An installed-but-unhealthy agent is tracked separately as a lower-severity
    operational issue, not as missing coverage.
    """
    pop = ev["endpoints"]
    out = []
    for e in pop:
        if not e["edr_installed"]:
            out.append({
                "entity": e["asset_id"],
                "label": f"{e['asset_id']} ({e['os']})",
                "detail": f"no EDR agent installed ({e['owner_department']})",
            })
    return out, len(pop)


def test_vendor_assessments(ev):
    """Critical and high-criticality vendors require assessment within 365 days."""
    pop = [v for v in ev["vendors"] if v["criticality"] in ("critical", "high")]
    out = []
    for v in pop:
        age = _days_since(v["last_assessment"])
        if age is None or age > 365:
            missing = [] if v["soc2_on_file"] else ["no SOC 2 on file"]
            out.append({
                "entity": v["vendor"],
                "label": f"{v['vendor']} ({v['criticality']})",
                "detail": f"{v['service']}; last assessed {age}d ago"
                          + ("; " + ", ".join(missing) if missing else ""),
            })
    return out, len(pop)


def test_policy_review(ev):
    """Policies must be reviewed within their stated cycle."""
    pop = ev["policies"]
    out = []
    for p in pop:
        age = _days_since(p["last_reviewed"])
        if age > p["review_cycle_days"]:
            out.append({
                "entity": p["policy"],
                "label": p["policy"],
                "detail": f"last reviewed {age}d ago against a "
                          f"{p['review_cycle_days']}d cycle (owner: {p['owner']})",
            })
    return out, len(pop)


def test_restore_testing(ev):
    """Backups must be restore-tested; a backup that has never been restored is
    an assumption, not a control."""
    pop = [b for b in ev["backups"] if b["backup_enabled"]]
    out = []
    for b in pop:
        if b["last_restore_test"] is None:
            out.append({
                "entity": b["system"],
                "label": b["system"],
                "detail": f"{b['frequency']} backup, offsite={b['offsite_copy']}, "
                          f"immutable={b['immutable']}, never restore-tested",
            })
    return out, len(pop)


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------
CATALOG = [
    {
        "id": "PR.AA-03",
        "function": "Protect",
        "category": "Identity Management, Authentication and Access Control",
        "title": "Users, services and hardware are authenticated",
        "nist_800_53": ["IA-2(1)", "IA-2(2)", "IA-5"],
        "iso_27001": ["A.5.17", "A.8.5"],
        "test": test_privileged_mfa,
        "impact": 5,
        "likelihood": 4,
        "remediation": "Enforce phishing-resistant MFA (FIDO2 or certificate-based) for all "
                       "privileged roles via Conditional Access; remove SMS as a permitted "
                       "method for admin accounts.",
        "owner": "IT Director",
        "sla_days": 30,
    },
    {
        "id": "PR.AA-05",
        "function": "Protect",
        "category": "Identity Management, Authentication and Access Control",
        "title": "Access permissions and authorizations are managed, incorporating least "
                 "privilege and separation of duties",
        "nist_800_53": ["AC-2(3)", "PS-4"],
        "iso_27001": ["A.5.11", "A.6.5"],
        "test": test_offboarding,
        "impact": 5,
        "likelihood": 4,
        "remediation": "Disable the identified accounts immediately. Automate deprovisioning "
                       "by joining the HRIS termination feed to Entra ID lifecycle workflows.",
        "owner": "IT Director",
        "sla_days": 7,
    },
    {
        "id": "PR.DS-01",
        "function": "Protect",
        "category": "Data Security",
        "title": "The confidentiality, integrity and availability of data-at-rest are protected",
        "nist_800_53": ["SC-28", "SC-28(1)"],
        "iso_27001": ["A.8.24"],
        "test": test_encryption_at_rest,
        "impact": 5,
        "likelihood": 3,
        "remediation": "Enable default encryption with customer-managed keys on the identified "
                       "stores and re-encrypt existing objects. Add a preventative policy "
                       "(SCP / Azure Policy) to block creation of unencrypted stores.",
        "owner": "Cloud Engineering Lead",
        "sla_days": 30,
    },
    {
        "id": "PR.DS-02",
        "function": "Protect",
        "category": "Data Security",
        "title": "The confidentiality, integrity and availability of data-in-transit are protected",
        "nist_800_53": ["AU-2", "AC-3"],
        "iso_27001": ["A.8.15", "A.8.20"],
        "test": test_public_storage_logging,
        "impact": 4,
        "likelihood": 4,
        "remediation": "Enable server access logging on the identified stores and ship to the "
                       "SIEM. Re-confirm the business need for public access; restrict via "
                       "CDN origin access control where the content must stay public.",
        "owner": "Cloud Engineering Lead",
        "sla_days": 30,
    },
    {
        "id": "DE.CM-01",
        "function": "Detect",
        "category": "Continuous Monitoring",
        "title": "Networks and network services are monitored to find potentially adverse events",
        "nist_800_53": ["AU-6", "SI-4"],
        "iso_27001": ["A.8.16"],
        "test": test_siem_coverage,
        "impact": 4,
        "likelihood": 4,
        "remediation": "Restore forwarding for the identified sources and add a SIEM health "
                       "monitor that alerts when any in-scope source stops reporting for 24h.",
        "owner": "Security Operations Manager",
        "sla_days": 14,
    },
    {
        "id": "PR.PS-02",
        "function": "Protect",
        "category": "Platform Security",
        "title": "Software is maintained, replaced and removed commensurate with risk",
        "nist_800_53": ["SI-2", "SI-2(2)"],
        "iso_27001": ["A.8.8", "A.8.19"],
        "test": test_patch_sla,
        "impact": 4,
        "likelihood": 5,
        "remediation": "Remediate outstanding critical patches. Investigate why these endpoints "
                       "fell out of the patch ring — most are likely offline or failing agent "
                       "check-in rather than genuinely unpatchable.",
        "owner": "IT Operations Manager",
        "sla_days": 30,
    },
    {
        "id": "PR.PS-05",
        "function": "Protect",
        "category": "Platform Security",
        "title": "Installation and execution of unauthorized software is prevented",
        "nist_800_53": ["SI-3", "CM-7"],
        "iso_27001": ["A.8.7"],
        "test": test_edr_coverage,
        "impact": 5,
        "likelihood": 4,
        "remediation": "Deploy the EDR agent to the identified assets. Add a monthly "
                       "reconciliation between the asset inventory and EDR console so coverage "
                       "gaps surface without a manual audit.",
        "owner": "Security Operations Manager",
        "sla_days": 14,
    },
    {
        "id": "GV.SC-04",
        "function": "Govern",
        "category": "Cybersecurity Supply Chain Risk Management",
        "title": "Suppliers are known and prioritized by criticality",
        "nist_800_53": ["SR-6", "SA-9"],
        "iso_27001": ["A.5.19", "A.5.22"],
        "test": test_vendor_assessments,
        "impact": 4,
        "likelihood": 3,
        "remediation": "Re-assess the identified vendors and collect current SOC 2 Type II "
                       "reports. Add assessment expiry to the contract renewal calendar so "
                       "review is triggered by date rather than by audit.",
        "owner": "Vendor Risk Manager",
        "sla_days": 90,
    },
    {
        "id": "GV.PO-02",
        "function": "Govern",
        "category": "Policy",
        "title": "Policy is reviewed, updated, communicated and enforced",
        "nist_800_53": ["PM-1", "PL-1"],
        "iso_27001": ["A.5.1"],
        "test": test_policy_review,
        "impact": 2,
        "likelihood": 4,
        "remediation": "Route the identified policies through review and re-approval. Move the "
                       "review calendar into the GRC tool so owners are notified 60 days before "
                       "expiry.",
        "owner": "CISO",
        "sla_days": 90,
    },
    {
        "id": "RC.RP-01",
        "function": "Recover",
        "category": "Incident Recovery Plan Execution",
        "title": "The recovery portion of the incident response plan is executed",
        "nist_800_53": ["CP-4", "CP-9", "CP-10"],
        "iso_27001": ["A.5.29", "A.8.13"],
        "test": test_restore_testing,
        "impact": 5,
        "likelihood": 3,
        "remediation": "Perform a documented restore test for each identified system and record "
                       "actual RTO against the target. Schedule restore testing semi-annually.",
        "owner": "IT Operations Manager",
        "sla_days": 60,
    },
]

BY_ID = {c["id"]: c for c in CATALOG}
