# Outgoing SNMP responses (R8)

R8 counts decoded plain SNMPv1/v2c response messages sent by the selected
device in each active window. Local destinations are included. Recognition uses
the message structure on any UDP port; port 161 alone is insufficient.
Requests, traps, incoming responses, encrypted SNMPv3, incomplete datagrams,
IPv4 fragments and traffic behind unsupported transport/extension layers are
excluded. No IP reassembly occurs. Repeated response packets count separately.
Payloads are inspected for classification but are not exported to feature CSVs.

The feature is `outbound_snmp_response_count`. Schema-6 baselines train its
threshold using `max(floor, mean + sigma * population_std)`. Defaults are sigma
3 and floor 3; detection requires observed count strictly greater than the saved
threshold. Zero-response training therefore flags four or more responses.
The floor is a policy assumption; legitimate SNMP polling can also trigger R8.
An alert requests review and does not establish an attack or reflection mechanism.

The `train` options are `--snmp-response-sigma` and
`--min-outbound-snmp-response-threshold`. Old feature files and baselines remain
usable with R8 disabled and an explicit warning; retrain from newly extracted
features to enable it. Earlier rules retain their original statistics and behavior.

See `snmp_rule_implementation_and_results.txt` for the Samsung development
experiment, ordered scoring, packet evidence, and limitations. Previously
inspected partitions are development data; independent final evaluation is pending.
