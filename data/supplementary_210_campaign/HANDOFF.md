# Reviewer campaign handoff

Evidence gates pass: True.

Results: SUMMARY.md, summary.json and results.csv.
Focused checks: checks/evidence.json. Full logs: cases/.

## Evidence gaps

No missing-exposure gate was triggered.

## Limits retained in the paper

- TBMR is an adaptation. Two declared interpretations cannot establish the authors intended either one.
- The baseline uses modified AODV headers, not a native-AODV build.
- Finite tests do not establish loop freedom, wraparound compatibility or protocol-specific forgery bounds.
- Wireless epoch recovery is tested between direct neighbors. Authenticated multi-hop anchor recovery remains untested.
- Controlled coordinated-witness tests do not cover mobile collusion, Sybil identities or forged recommendations.
- The ESP8266 evidence covers hash loops on one chip. Full-chain storage exceeds its reported free heap.
- Experiments cover three 20-percent-attacker cells, not every original matrix cell.
- Results still require independent inspection and manuscript, response-letter and artifact updates.
