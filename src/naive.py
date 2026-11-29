"""
Naive versions of five controls — the checks you write before you look at the data.

Each one is defensible on its face and wrong in practice, because it ignores a
benign pattern that exists in every real environment. Running both versions is
the point of the project: it turns "my checks are accurate" into a number.
"""

from controls import _days_since


def naive_privileged_mfa(ev):
    """Flags every privileged identity without strong MFA.

    Misses that service accounts authenticate non-interactively. They cannot
    present an MFA factor and are governed by credential rotation instead.
    """
    pop = [u for u in ev["identities"] if u["privileged"] and u["account_enabled"]]
    return [{"entity": u["user_id"], "label": u["display_name"],
             "detail": f"privileged, mfa={u['mfa_method']}"}
            for u in pop if u["mfa_method"] in ("none", "sms")], len(pop)


def naive_offboarding(ev):
    """Flags everyone with a termination date.

    Misses that the overwhelming majority were correctly disabled — which is the
    control working, not failing.
    """
    pop = [u for u in ev["identities"] if u["termination_date"]]
    return [{"entity": u["user_id"], "label": u["display_name"],
             "detail": f"terminated {u['termination_date']}"}
            for u in pop], len(pop)


def naive_public_storage(ev):
    """Flags every publicly accessible store.

    Misses that public static web content is an intended configuration. Without
    the logging condition this fires on the corporate website's asset bucket
    every single run, which is how a control gets ignored.
    """
    pop = ev["storage"]
    return [{"entity": b["resource_id"], "label": b["name"],
             "detail": "publicly accessible"}
            for b in pop if b["public_access"]], len(pop)


def naive_edr(ev):
    """Flags any endpoint whose EDR is not installed *or* not healthy.

    Misses that a transiently unhealthy agent is an operations ticket, not a
    coverage gap. Mixing the two inflates the finding count and buries the
    assets that genuinely have no protection.
    """
    pop = ev["endpoints"]
    return [{"entity": e["asset_id"], "label": e["asset_id"],
             "detail": f"edr_installed={e['edr_installed']}, healthy={e['edr_healthy']}"}
            for e in pop if not e["edr_installed"] or not e["edr_healthy"]], len(pop)


def naive_vendor_assessments(ev):
    """Flags any vendor assessed more than a year ago.

    Misses that the policy scopes annual review to critical and high vendors.
    Flagging the janitorial contractor is not a risk finding; it is noise that
    costs a vendor manager real time to dismiss.
    """
    pop = ev["vendors"]
    out = []
    for v in pop:
        age = _days_since(v["last_assessment"])
        if age is None or age > 365:
            out.append({"entity": v["vendor"], "label": v["vendor"],
                        "detail": f"last assessed {age}d ago"})
    return out, len(pop)


NAIVE = {
    "PR.AA-03": naive_privileged_mfa,
    "PR.AA-05": naive_offboarding,
    "PR.DS-02": naive_public_storage,
    "PR.PS-05": naive_edr,
    "GV.SC-04": naive_vendor_assessments,
}
