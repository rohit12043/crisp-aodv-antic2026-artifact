# Reviewer experiments

The runner builds a separate AODV library and driver under its output folder.
It copies source files and shared libraries before building. Original sources
and old results are not overwritten. Run commands are in `run.py --help`.

Run the complete campaign from the paper directory:

```bash
python3 tests/reviewer_v2/complete.py --workers 3 --hours 6
```

The current version has not been executed. The command compiles the isolated
code, runs the focused checks first and starts the campaign only if they pass.
It schedules 210 simulations: seven modes, three scales and ten run indices.
Six hours is a campaign stopping limit, not a promised completion time.
An interrupted campaign resumes with the same command. Failed cases require
inspection followed by `--retry-failed`, which archives their old outputs.
Do not edit sources or switch branches before compilation finishes.

Results are saved in `submission_complete/`. Share `HANDOFF.md`,
`HANDOFF.json`, `SUMMARY.md` and `summary.json` after completion. A zero exit
status requires both simulation completion and the measured-exposure gates.
No performance advantage or successful detection rate is required for a pass.

Modes:

- `full`: normal CRISP.
- `ofa_only`: OFA with all structural, reputation, corroboration and trust route
  selection disabled. No reputation observations or timers run.
- `ofa_off`: CRISP with OFA disabled.
- `replay_only`: CRISP with a blackhole that sends a replay only after verifying
  a received tuple. It never substitutes a zero tag when a tuple is missing.
- `tbmr`: an explicitly documented ns-3 adaptation of TBMR Algorithms 1 to 4.
- `tbmr_literal`: a sensitivity check using the printed repeated-DC denominator
  and reciprocal recommender count. Its other adaptation choices are unchanged.
- `modified_aodv`: security disabled in the modified AODV module. This is not
  a native-AODV wire-overhead experiment.

## TBMR choices required by the paper's incomplete definitions

Source: Kumar, Sharma and Athithan, DOI 10.1007/s11276-023-03480-9.
The author-supplied PDF has SHA-256
`ddc6aaa9660b33c137641b2262ce94bcc3cbe9a7aa26f86efdce9b7e6b471dce`.

Eq. (1) repeats DC in its denominator. This adaptation uses DC+DNC+2 for both
probabilities. The non-cooperation probability enters the exclusion decision.
Eq. (2) leaves the representation of RS unspecified. The default
uses a recommendation contribution of 0.1 times the mean received trust score,
which is equivalent to defining RS as the reciprocal of that contribution.
The alternative `--reciprocal-rs` uses 1/(number of recommenders), or zero when
none exist, with the resulting trust score clipped to [0,1]. Neither choice
is claimed to be an author-verified interpretation of the ambiguous equation.

The trust score uses 0.5 PFR + 0.3 HELLO reception ratio + 0.1 historical trust
plus the recommendation contribution. The detection threshold is 0.7.
Historical trust starts at 1 and is an EMA with factor 0.5. Unknown neighbors
bootstrap at trust 1 after a received HELLO. A node recomputes its table every
20 new forwarding observations in a configurable 100-packet observation block.
This defines the otherwise unspecified intended packet budget for forwarders.
HELLO reception ratio divides observed HELLOs by one expected HELLO per second
since first reception, capped at one. AODV can suppress HELLO transmission
after other broadcasts. This estimate therefore includes suppression as well
as reception loss. Per-neighbor sent-HELLO counts are unavailable to the observer.
Trust evaluation uses cumulative forwarding counts and a node-wide evaluation
interval. These are adaptation choices, not details uniquely specified by TBMR.

The observer uses actual promiscuous Wi-Fi reception. It starts a one-second
watchdog after sending a data packet to a forwarding neighbor. Hearing that
neighbor forward the same packet gives cooperation evidence. A timeout gives
non-cooperation evidence. Normal wireless loss and congestion can therefore
cause false positives. There is no simulator attack-drop callback in the
defense. Packet UID is used as the ns-3 packet identifier.

Trust and exclusion reports travel in actual UDP broadcast packets on port
49001. Reports have a sender sequence and duplicates are rejected. Reports
are accepted only from recently heard, currently trusted neighbors. This
assumes network-layer neighbor identities, without cryptographic report
authentication. Forged recommendations remain outside this experiment.

Route discovery unicasts each RREQ to recently advertised neighbors with
trust at least 0.7. Detected malicious neighbors remain excluded from incoming
RREQ/RREP processing. Existing routes are invalidated and exclusion reports
are broadcast to upstream neighbors. These packets are counted separately.

## Measurements and scope

Each case saves full protocol event logs, observer coverage samples and
control-message counts. First honest confirmation, undetected attackers and
malicious transit drops before confirmation are reported per attacker.
Application Tx minus Rx is reported separately from malicious transit drops.
Neither first confirmation nor final observer coverage is called full isolation.
Final detection scores use the union of honest observers' final confirmed sets.
They are separate from the legacy summary, which includes attacker observers.
Replay acceptance is recorded at honest receivers whose immediate sender is
an attacker. Counts deduplicate packet UID and receiver pairs. A replay that
is lost or excluded before verification is not counted as an OFA decision.
Acceptance of a genuine tag does not establish successful data forwarding.

Mobility streams start at 1000, Wi-Fi at 2000 and routing at 3000. These are
new supplementary runs and must not be pooled with the original 480 as extra
independent samples. Keep the baseline and CRISP controls in this new batch.

Results include descriptive per-mode Student-t intervals and paired Student-t
contrasts blocked by run index and explicit stream allocation. Equal trajectories
are not asserted. Each contrast also has a 10,000-resample percentile bootstrap
interval. All intervals are unadjusted. Holm correction covers the 15 scheduled
full-minus-comparator contrasts in the complete seven-mode campaign. Source,
binary and dependency hashes are checked at completion. A changed input or
failed case prevents a complete status. Existing output folders are resumable
only with identical plans and hashes.

Five user-supplied ESP8266 serial captures are retained in `../esp8266/`.
Run `python3 tests/esp8266/verify_capture.py` from the paper directory to check
their structure and arithmetic. These measure hash loops on one 80 MHz chip.
The reported 51,496-byte free heap cannot hold the 80,008-byte full chain.
No script proves loop freedom, authenticated multi-hop recovery, native-AODV
overhead or full MCU deployment.

## Focused checks before the campaign

The frozen library runs ten indices each for the 39-assertion verifier and
epoch receive-path checks, nine-assertion wireless epoch recovery checks and
18-assertion sequence-path checks. It also runs both coordinated-witness
conditions and both fixed-topology genuine-replay controls at ten indices.
Fifteen reputation rule assertions, the host verifier benchmark, C++/Python
hash vectors and serialization round trips are checked once.

The TBMR watchdog checks include a forwarding control and a silent-drop case.
They check persistent exclusion, then send an RREQ and RREP from the excluded
relay over Wi-Fi and require both to reach the exclusion filter. A TTL-expiry
positive control distinguishes a deliberately silent drop from an IPv4 Drop
callback. Trust-score checks cover weighting, the empty recommendation case
and reciprocal-score clipping.

## Reviewer coverage and remaining scope

| Reviewer point | Evidence scheduled or retained | Limit retained |
|---|---|---|
| R1.1 | Fresh vectors, serialization checks and receive-path tests | No protocol-specific iterated-chain security proof |
| R1.2 | Fresh sequence, RERR, rollover and intermediate-reply checks | No loop-freedom or full sequence-reset compatibility proof |
| R1.3 and R2 | Fresh missed-epoch receive-path and direct Wi-Fi recovery checks, retained supplementary N=50 traces | No authenticated multi-hop recovery claim |
| R1.4 | Fresh rule and coordinated-witness tests | Mobile collusion and forged recommendations are untested |
| R1.5 | Readable observation definition, forwarding watchdog controls for TBMR | CRISP itself still observes control traffic, not data forwarding |
| R1.6 | Strict genuine-tag replay campaign, honest-observer coverage, per-attacker confirmation and loss counters | No full-isolation or universal replay-defense claim |
| R1.7 | Two declared TBMR interpretations, true OFA-only, OFA-disabled and baseline controls | TBMR is an adaptation, baseline headers are modified, all component combinations are not tested |
| R1.8 | Control Tx and payload bytes, trust-report bytes, host benchmark and supplied MCU hash captures | No native-AODV overhead or full MCU deployment, invalid-proof work remains not tightly bounded |
| R1.9 | Frozen dependencies, explicit streams, complete logs, intervals and prespecified Holm family | Supplementary runs are separate from the original matrix and require artifact publication |
| R1.10 | Packet sizes and round trips | PDF layout, figures and references require final packaging checks after manuscript edits |

Protocol changes exist only in the generated isolated library. They must be
included in the artifact if their results are included in the manuscript.
Do not describe these as reruns of an unchanged primary implementation.
