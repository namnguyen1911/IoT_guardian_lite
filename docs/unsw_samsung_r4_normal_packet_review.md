# R4 normal alert: May 31 11:03 UTC

Reviewed November 28, 2026. The third normal partition had one R4 alert:
six incoming SYN packets exceeded the threshold 3.7981337845619683.

## Finding

The six requests are **six distinct, completed local TCP connections**, not six
retransmissions of an unfinished connection. They all retrieve the camera's
device-description document and close normally. This supports a likely benign
false-positive interpretation under the supplied normal-recording designation.

- Sender: `192.168.1.165`, MAC `ec:1a:59:83:28:11`.
- Existing UNSW filename/MAC mapping identifies that MAC as the Belkin Wemo
  motion sensor; this is a mapping-based identification, not hardware authentication.
- Receiver: Samsung camera `192.168.1.248`, TCP port `49152`.
- Observed SYN times: 11:03:46.362381, 11:03:46.518591,
  11:03:48.488020, 11:03:48.489393, 11:03:48.622380, 11:03:48.622791 UTC.
- Different client source ports: `4741`, `4743`, `4750`, `4751`, `4758`, `4759`.

Each session shows one incoming SYN, a matching camera SYN/ACK, and a client ACK.
The client then sends `GET /rootDesc.xml HTTP/1.1`, and the camera returns
`HTTP/1.1 200 OK`. Observed HTTP request and response payload lengths are 186
and 1,170 bytes per session. Both endpoints send FIN, the FINs are acknowledged,
and no RST is observed in any of these six sessions.

In simple terms: another local device asks the camera for its description six
times through separate connections. R4 notices the number of requests; it does
not examine successful application exchanges or distinguish them from incomplete
SYN floods. The traffic is consistent with local device discovery/description
retrieval. This does not prove the sender's intent or independently certify all
traffic in the minute as benign.

## Scope, evidence, and checks

Inspected TCP context from 11:02:00 UTC inclusive to 11:05:00 UTC exclusive in
the May 31 camera-only working capture. All six sessions are visible within
11:03. Checked sequence/acknowledgment relationships for establishment and FIN
acknowledgment rather than inferring success solely from packet flags.

Evidence is saved in
`outputs/samsung_r4_ordered_comparison/normal/packet_review/`:

- `tcp_context_1102_1104.json`: observed TCP header context.
- `related_tcp_packets.json`: packets involving the source peer.
- `summary.json`: six session summaries, HTTP request/status lines, and findings.

Verified the revised baseline hash and all ordered-comparison result artifact
hashes remain unchanged. No threshold, exception, baseline, or source-code change
was made, and no scoring run was repeated during this investigation.

## Implication

Keep the measured outcome: R4 flags one of 203 normal test minutes and none of
120 validation minutes. The initial training sample did not yield a threshold
high enough to tolerate this particular benign-looking burst. Merely suppressing
repeat SYN tuples would not remove this alert: all six connection tuples differ.

Next: agree whether to keep R4 as a broad review alert or design additional
connection-completion/context evidence. Do not silently raise its threshold to
fit inspected test data; any revised design needs normal validation and a fresh
independent held-out evaluation. ARP identity manipulation remains a separate
unresolved detection gap.
