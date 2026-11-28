# IoT-23 same-endpoint baseline feasibility search

Inspected November 27, 2026. No application code or datasets were changed and
no baseline was trained. This is a feasibility audit, not completed evaluation.

## Scope

Local root:
`data/raw/iot_23_datasets_full/opt/Malware-Project/BigDataset/IoTScenarios/`.

All 20 malware-scenario READMEs and primary capture first-packet timestamps were
checked. Up to 2,000 connection rows per malware log were screened. The complete
logs for scenarios 3, 8, 20 and 21 were previously read; this continued search
also read the complete logs for scenarios 7 and 9. Large remaining logs were
not fully scanned. A sampled malicious connection already occurring shortly
after capture start is sufficient to rule out 30 pre-first-malicious minute
windows within that prefix, even without locating the absolute earliest label.

This search targets pre-malware normal-data candidates in the same recording.
It does not establish that every possible recovery period, separate recording,
or cross-scenario physical-device match has been exhausted.

## Three pre-malware candidates

Times are UTC; end bounds exclude the whole minute containing the earliest
known malicious connection or the README execution boundary, whichever is
earlier. First partial minute bins are excluded.

| Scenario | Observed target IP | Observed MAC | Conservative end | Candidate active MAC-attributed minute bins | Attributed packets in those bins |
| --- | --- | --- | --- | ---: | ---: |
| 7-1, Mirai | `192.168.100.108` | `b8:27:eb:31:10:59` | 2018-07-20 15:41 | 9 | 339 |
| 8-1, Hakai | `192.168.100.113` | `b8:27:eb:7d:6b:a6` | 2018-07-31 14:24 | 67 | 475 |
| 9-1, Hajime | `192.168.100.111` | `b8:27:eb:dc:93:d0` | 2018-07-25 09:52 | 6 | 30 |

These are candidate bins containing attributed packets, not independently
certified continuous clean recording coverage. Prefix inspection stopped at the
first encountered cutoff packet. A full alignment audit, out-of-order timestamp
check and label-to-window design remain necessary before training.

Scenario 8's previous count of 65 referred to IP-attributed active bins. The
MAC-based count is 67 because it also includes minutes with device-attributed
non-IP Ethernet traffic. MAC counting matches the application's feature policy.

## Label and timeline evidence

### Scenario 7

- Capture first packet: July 20, 2018 at 15:31:24 UTC.
- README execution: 17:43 CEST, interpreted as 15:43 UTC.
- Complete log's earliest malicious connection: 15:41:49.281788 UTC, earlier
  than the README time. Exclude the 15:41 minute and later.
- Complete label counts: 75,955 Benign; 11,378,759 Malicious connections.
- Before 15:41, 66 connection starts are labeled Benign; five have unset
  durations. No known-duration earlier flow extends past the cutoff.
- Only nine complete-boundary active minutes remain after removing the first
  partial bin. This cannot meet the current default of 30 training windows.

### Scenario 8

- Capture first packet: July 31, 2018 at 13:15:11 UTC.
- README execution: 16:27:14 CEST, interpreted as 14:27:14 UTC.
- Complete log's earliest malicious connection: 14:24:04.299948 UTC. Use the
  earlier label boundary, not the later README time.
- Complete label counts: 2,181 Benign; 8,222 Malicious, detailed label C&C.
- Before 14:24, 113 connection starts are labeled Benign. Two have unset
  durations; no known-duration earlier flow extends beyond the cutoff.
- Candidate period begins after the first partial 13:15 bin, ending at 14:24.
  It contains 67 active MAC-attributed minute bins and 475 packets.
- Best preliminary candidate for the current minimum, but sparse traffic,
  unset durations, capture/label coverage and normal eligibility need review.
  Malware absence is not proven solely by the lack of malicious labels.

### Scenario 9

- Capture first packet: July 25, 2018 at 08:53:47 UTC.
- README says malware executed July 25 at 11:52 CEST (09:52 UTC), but its
  separate capture-start line says July 26 and conflicts with the actual file.
- Complete log's earliest malicious connection: July 25 at 13:28:50.659327 UTC.
  Do not treat the entire time before this label as clean, because the README
  documents malware execution much earlier. Conservatively end at 09:52.
- Complete label counts: 22,548 Benign; 6,355,745 Malicious connections.
- Before 09:52, six connection starts are labeled Benign. One known-duration
  flow extends past the cutoff; no durations are unset in those six rows.
- Although the wall-clock lead-in is almost an hour, it has only six complete-
  boundary active minute bins with 30 packets after removing the first partial
  bin. Empty minutes must not be added as zeros merely to reach 30 windows.

## Remaining scenario screening

For each scenario below, a malicious connection already appears within about
six minutes of the first capture packet in the inspected log material:

`1, 3, 17, 20, 21, 33, 34, 35, 36, 39, 42, 43, 44, 48, 49, 52, 60`.

This prevents obtaining 30 one-minute pre-first-malicious training bins from
those initial segments. It does not prove that every later benign-labeled
connection is malicious, or rule out other independently justified normal
recordings. Benign-labeled flows after infection are not by themselves evidence
of a clean whole-device training period.

Scenario 17 mentions an outage and malware not surviving a reboot. That note
does not establish a sufficiently recorded, independently clean recovery period;
such a period was not validated in this search. Reused IPs or similar RPi names
across scenarios do not prove the same physical device with unchanged behavior.

## Conclusion and next gate

There are three identifiable pre-malware candidates (7, 8 and 9), but only
scenario 8 currently has enough observed active bins for the default 30-window
minimum. Scenarios 7 and 9 could support explicitly limited short-baseline
experiments, but lowering the minimum would be a disclosed methodological
change and should not be used merely to claim extra fully validated devices.

The three benign-only consumer-device recordings are Hue, Echo and Somfy;
they are not automatically matched normal references for these malware hosts.

Next: validate scenario 8's endpoint attribution, label-to-packet alignment,
normal-period eligibility and temporal split, while preserving enough normal
data for an independent check. Keep boundary/unknown-duration windows uncertain
until justified. Separately verify dataset use terms: several bundled READMEs
contain older authorization language, which must be reconciled with the current
official release terms before claiming licensing has been established.

No data split, anomaly labels, baseline, predictions or metrics were created
by this audit. No application tests were rerun for read-only investigation.
