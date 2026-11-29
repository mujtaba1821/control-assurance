# Control Assurance Engine

GRC automation for a mid-size company. Ten NIST CSF 2.0 controls are tested against real
evidence — identity, cloud storage, endpoints, logging, vendors, policy and backups — then
scored for risk and turned into a risk register and a POA&M an auditor would recognise.

**Result: 55 control failures found across 720 tested items, with zero false positives.**
The naive version of the same checks produced 60 alerts of which 36 were wrong. The
difference is five conditions, and the project exists to measure that difference.

| | Naive checks | Tuned checks |
| --- | --- | --- |
| Alerts | 60 | 24 |
| False positives | 36 | 0 |
| Precision | 40% | 100% |
| Planted findings caught | 55 / 55 | 55 / 55 |

*Precision is measured against synthetic evidence whose benign patterns the author designed.
Treat 100% as "no known false positives on this data", not a production claim.*

## The problem this is about

Most control automation fails in one direction: it flags everything that pattern-matches a
failure, a human dismisses the noise, and within two quarters nobody reads the report. The
hard part of GRC automation is not finding violations. It is not crying wolf about the 23
accounts that were offboarded correctly.

So the evidence generator plants benign look-alikes on purpose, next to the real failures:

| Real failure | Benign look-alike that must not be flagged |
| --- | --- |
| 5 terminated staff whose accounts are still enabled | 23 terminated staff correctly disabled |
| 6 endpoints with no EDR agent | 9 endpoints whose agent is installed but restarting |
| 7 privileged humans on SMS or no MFA | 6 service accounts that cannot present an MFA factor |
| 2 public buckets with no access logging | 1 public bucket for website assets, fully logged |
| 4 critical vendors with a stale assessment | 1 janitorial vendor out of annual-review scope |

Each tuned check adds the one condition that separates the two. `src/naive.py` keeps the
untuned version of all five so the cost of leaving that condition out stays measurable.

## The controls

Each is a CSF 2.0 subcategory cross-mapped to SP 800-53 Rev 5 and ISO/IEC 27001:2022
Annex A, with an automated test, an impact/likelihood rating, a named owner and a
remediation SLA.

| Control | Function | What it tests | Failed / tested | Residual |
| --- | --- | --- | --- | --- |
| PR.AA-03 | Protect | Privileged accounts on phishing-resistant MFA | 7 / 16 | 11.0 Moderate |
| PR.AA-05 | Protect | Accounts disabled when employment ends | 5 / 28 | 6.9 Moderate |
| PR.DS-01 | Protect | Regulated data encrypted at rest | 3 / 6 | 9.0 Moderate |
| PR.DS-02 | Protect | Public storage has access logging | 2 / 3 | 11.7 Moderate |
| DE.CM-01 | Detect | Log sources forwarding to the SIEM | 4 / 14 | 6.9 Moderate |
| PR.PS-02 | Protect | Critical patches inside the 30-day SLA | 18 / 312 | 4.9 Low |
| PR.PS-05 | Protect | EDR deployed to every managed endpoint | 6 / 312 | 4.3 Low |
| GV.SC-04 | Govern | Critical vendors assessed within 365 days | 4 / 8 | 7.2 Moderate |
| GV.PO-02 | Govern | Policies reviewed within their cycle | 3 / 12 | 3.2 Low |
| RC.RP-01 | Recover | Backups restore-tested | 3 / 9 | 7.0 Moderate |

Aggregate inherent risk 162 → residual 72.1, a 55.5% reduction.

## Risk scoring

Inherent risk is impact × likelihood on a 1–5 scale. Residual risk applies the control's
*measured* effectiveness rather than a self-assessed rating:

```
effectiveness  = 1 − (failed items / tested items)
residual       = inherent × (1 − effectiveness × 0.80)
```

The 0.80 cap means no control reduces risk to zero. A control passing every test still
leaves 20% of inherent risk standing, which is what "residual" is supposed to mean and what
a maturity-score spreadsheet usually loses.

Population size matters here. PR.PS-02 has 18 failures and PR.DS-01 has 3, but PR.DS-01
scores worse — 3 of 6 regulated stores unencrypted is a broken control, while 18 of 312
endpoints behind on patching is a control working at 94%.

## The evidence

`src/generate.py` builds a seed-pinned snapshot of Northwind Freight Systems, a fictional
340-person logistics company on AWS, Entra ID and M365:

- **346 identities** — employees across 10 departments, 6 service accounts, 28 terminated
- **20 storage resources** — S3 and Azure Blob, classified regulated or internal
- **312 endpoints** — Windows, macOS and Linux, with EDR, patch and encryption state
- **14 log sources** — identity, cloud, SaaS, endpoint, network, application
- **12 vendors** — tiered critical through low, with assessment dates and SOC 2 status
- **12 policies** and **9 backup systems**

Every planted failure is written to `data/ground_truth.json`, which is what makes the
precision and recall numbers above possible. All IPs come from reserved ranges
(RFC 5737, RFC 2544, RFC 6598). No real organization, person or host is implicated.

## Output

- **Control assessment** — status, effectiveness, framework mappings, per-finding detail
- **Risk register** — ranked by residual risk, each entry phrased as a business consequence
  rather than a technical condition
- **POA&M** — owner, remediation, three dated milestones, scheduled completion from the
  control's SLA, ready for `results/poam.csv`
- **Dashboard** — `dashboard/index.html`, light and dark, no dependencies

## Run it

```bash
python src/run.py          # generate evidence, assess, write results/ and dashboard/
```

No third-party packages. Python 3.9+.

Open `dashboard/index.html` for the interactive view.

## Repo layout

```
src/generate.py   synthetic evidence generator with labeled ground truth
src/controls.py   control catalog: CSF 2.0 + 800-53 + ISO 27001, with automated tests
src/naive.py      untuned versions of five checks, kept for comparison
src/assess.py     assessment, risk scoring, register, POA&M, self-validation
src/run.py        end-to-end pipeline
data/             generated evidence + ground_truth.json
results/          assessment.json, risk_register.csv, poam.csv
dashboard/        index.html, data.js
```

## Limitations

- The evidence is synthetic and the benign noise is the author's own design. Real
  environments contain patterns this generator does not model.
- Ten controls is a deliberate subset. CSF 2.0 has 106 subcategories.
- Impact and likelihood ratings are the author's judgement, not an organization's risk
  appetite. In practice those come from the business, and changing them changes every
  residual score.
- The checks read a generated snapshot, not live cloud APIs. Wiring the same catalog to
  AWS Config, Microsoft Graph and an MDM is the obvious next step.

---

Built by Mujtaba Ali — Cybersecurity Analytics & Operations, Penn State.
