# Detector rules and initial validation run

Newly extracted features and trained schema-2 baselines support R4, incoming
TCP SYN packet counts. Legacy schema-1 baselines retain R1–R3 and explicitly
report R4 disabled. See [incoming SYN rule](inbound_syn.md) for migration and
testing. The Ring example below documents the original three-rule experiment.

## Purpose

The detector compares selected feature windows with a saved device baseline. It
reads thresholds and destinations without updating them. An alert describes a
deviation requiring review, not a confirmed attack. No evaluation labels are
created from these alerts.

## Command

```powershell
python -m iot_guardian.cli detect --features data/processed/ring_60s.csv --baseline outputs/ring_baseline.json --start 2017-04-05 --end 2017-04-09 --out outputs/ring_validation/alerts.csv
```

This scores only the 101 validation windows in `[2017-04-05, 2017-04-09)` UTC.
Output already exists locally; choose a new output filename to repeat the run.
The 117 final-test windows are not scored. Full feature-file bytes are hashed
for provenance; row boundaries are read to select dates, but rules are not
applied to excluded training or final-test rows.

## Rules

| Rule | Input and trigger | Explanation/evidence |
| --- | --- | --- |
| R1 | At least one new outbound global-unicast destination IP not present in the matching baseline, after exclusions | Lists new addresses and baseline known-destination count |
| R2 | `new_connection_count > saved connection threshold` | Observed count, training mean/std and threshold |
| R3 | `byte_count > saved volume threshold` | Observed bytes, training mean/std and threshold |
| R4 (schema 2) | `inbound_syn_count > saved inbound SYN threshold` | Incoming SYN packet count including repeats, training mean/std and threshold |
| R5 (schema 3) | At least one ARP sender claim conflicts with an explicitly saved trusted IP/MAC mapping | Expected and observed identities plus conflicting claim counts |
| R6 (schema 4) | `inbound_udp_count > saved UDP threshold` | Incoming UDP packet count, training mean/std and threshold; repeated packets count individually |
| R7 (schema 5) | `inbound_icmp_echo_request_count > saved echo threshold` | Incoming IPv4 type 8/code 0 count and training statistics; high echo activity is not proof of a particular exploit |

Equality does not trigger R2/R3. Counts already follow the extractor's outbound
TCP-SYN approximation; UDP packets are not treated as connections. Byte counts
include both attributed directions. No severity ranking or attack attribution
is claimed.

R1 excludes addresses classified by Python `ipaddress` as non-global,
multicast, unspecified, reserved, loopback or link-local. This excludes local
gateways, local DNS/DHCP infrastructure, private addresses and broadcasts from
destination novelty alerts. Global external DNS/NTP/cloud addresses are not
automatically exempt. Allow a justified individual IP or CIDR with repeated
`--allow-destination` options, for example `--allow-destination 8.8.8.8`.
The effective allowlist and Python version are recorded in metadata. Changing
exclusions is a configuration decision to review during validation, not a reason
to silently relabel alerts. Known destinations are compared in canonical IP form.

## Matching, unknown devices and overlap checks

- Each known device must have a profile for the exact feature window size.
  A 300-second row cannot use a 60-second baseline; this returns an error.
- Unknown devices receive a separate `unknown_device_for_review` window status,
  a null prediction (blank in CSV), and no R1/R2/R3 alerts. They are not counted
  as rule-positive or negative known-device windows.
- Scoring rejects windows intersecting any recorded training span for that
  device, even with renamed capture IDs or a different width. This conservative
  check also rejects gaps between the first/last training windows. Separate
  captures of the same device at coincident times require provenance review;
  this command does not provide an overlap bypass.
- Duplicate selected row keys and overlapping selected windows for the same
  device/width across capture IDs are rejected.
- Complete, aligned 60/300-second windows must fall within the selected interval.
  A boundary cutting through a window returns an error. Missing minutes are not
  filled with zeros.
- Invalid baselines, nonfinite/negative thresholds, malformed selected counts
  and destination lists, empty selections, and mixed real/synthetic selected
  records return clear errors. Synthetic-only scoring against a real baseline
  is allowed for explicitly documented experiments; output remains synthetic.

## Outputs

| File | Contents |
| --- | --- |
| `outputs/ring_validation/alerts.csv` | One row per triggered rule per window |
| `outputs/ring_validation/alerts_windows.csv` | One row per selected window with status, boolean/null prediction and triggered-rule list |
| `outputs/ring_validation/alerts.metadata.json` | Source/baseline hashes, date boundaries, allowlist/policy, Python version, counts and warnings |

Use `--windows-out` to change the prediction CSV path. The metadata sidecar uses
the alerts filename with `.metadata.json`. All three paths must be distinct;
existing files are preserved. Processing/validation finishes before exports,
but filesystem errors during export can leave a partial set of files and return
an error. A failed export is not a completed run.

R1 observed/baseline/threshold values mean novel-destination count / zero / zero;
the actual novel addresses are in JSON evidence. R2/R3 baseline values are the
training means, with separate saved thresholds. Alert rows include capture ID,
device, UTC window start, width, rule, observations, explanation and real/synthetic
marker. Multiple rules in one minute yield multiple alert rows but one positive
window. Future metrics must use the window predictions to avoid double-counting.

## Actual validation results

Initial settings were kept unchanged and the allowlist was empty:

| Measure | Count |
| --- | ---: |
| Selected validation minutes | 101 |
| Known-device windows scored | 101 |
| Unknown-device windows | 0 |
| Windows with at least one rule | 4 |
| Windows with no rule triggered | 97 |
| R1 alerts | 4 |
| R2 alerts | 3 |
| R3 alerts | 0 |
| Total rule alerts | 7 |

For example, `2017-04-05T18:03:00Z` triggered R1 for `203.213.88.59` and R2 for
four new TCP starts, exceeding the saved threshold of 3.0170878355055404.
Both alerts belong to one flagged minute. This does not establish why the
destination was contacted or whether the traffic was malicious.

No thresholds were adjusted, no final-test rows were scored, and no recall,
precision or false-positive rate was calculated. Ground-truth attack labels
remain unavailable. The four minutes have now been inspected using TShark; see
[validation_review.md](validation_review.md). New destinations were associated
with captured time-pool DNS answers and NTP request/response pairs; the three
connection alerts represent four distinct port-443 starts each. No settings
were changed. Configuration decisions and freezing remain pending.

## Verification

`python -m pytest -q`: **70 tests passed** across the project, including 35
new detector cases. Synthetic cases verify all three rules, below/equal/above
threshold behavior, destination exclusions/allowlists, IPv6, per-device profiles,
unknown-device null status, window-size mismatch, training overlap under renamed
IDs, duplicate scoring windows, malformed input/baselines, held-out selection,
CSV output, multiple-alert aggregation and output preservation.

PowerShell independently compared numerical validation alerts with their source
CSV values/thresholds, checked all output dates, confirmed alert-to-window
aggregation, and verified the baseline SHA-256 stayed unchanged. The final run
above supersedes preliminary flat `outputs/ring_validation_alerts.*` files from
the same implementation session; both runs yielded the same alert counts.

Schema-6 baselines add R8 for unusual outgoing SNMP response counts. The default floor is 3 and triggering is strict `observed > threshold`. Legitimate management can trigger it; see [SNMP response scope and configuration](snmp_responses.md). Older baselines keep R8 disabled.
