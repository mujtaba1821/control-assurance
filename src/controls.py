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
