#!/usr/bin/env python3
"""Build, check and record the supplementary reviewer campaign."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
PAPER = HERE.parents[1]
ROOT = PAPER.parent


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=HERE / 'submission_complete')
    parser.add_argument('--workers', type=int, default=3)
    parser.add_argument('--hours', type=float, default=6)
    parser.add_argument('--retry-failed', action='store_true')
    options = parser.parse_args()
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    protected = ROOT / 'experiment_results/final_scale_attack_matrix/matrix_summary.csv'
    before = digest(protected)
    subprocess.run([sys.executable, str(PAPER / 'tests/esp8266/verify_capture.py')], check=True)
    command = [sys.executable, str(HERE / 'run.py'), '--output', str(output), '--workers', str(options.workers),
               '--hours', str(options.hours), '--cells', '40:20,60:20,80:20', '--runs', '10', '--sim-time', '150']
    if options.retry_failed:
        command.append('--retry-failed')
    process = subprocess.run(command)
    if digest(protected) != before:
        raise RuntimeError('Original matrix changed during the campaign. Do not combine results.')
    if process.returncode:
        print('Campaign incomplete. Inspect logs. Rerun this same command to resume interrupted cases.', flush=True)
        raise SystemExit(process.returncode)
    summary = json.loads((output / 'summary.json').read_text())
    checks = json.loads((output / 'checks/evidence.json').read_text())
    issues = []
    for nodes in (40, 60, 80):
        records = [json.loads(path.read_text()) for path in (output / 'cases').glob(f'n{nodes}_a20_*_r*/record.json')]
        replay = [row for row in records if row['mode'] == 'replay_only']
        if sum(row['measurements']['replay_first_hop_accepts'] for row in replay) == 0:
            issues.append(f'{nodes} nodes: no honest first-hop acceptance of a genuine replay was observed')
        for mode in ('tbmr', 'tbmr_literal'):
            selected = [row for row in records if row['mode'] == mode]
            if sum(row['measurements']['watchdog_forwarded'] + row['measurements']['watchdog_timeouts'] for row in selected) == 0:
                issues.append(f'{nodes} nodes: {mode} had no forwarding observations')
            if sum(row['measurements']['tbmr_trusted_rreq_tx'] for row in selected) == 0:
                issues.append(f'{nodes} nodes: {mode} did not exercise trusted-neighbor discovery')
        ofa = [row for row in records if row['mode'] == 'ofa_only']
        if sum(row['metrics']['crispAuthFailures'] for row in ofa) == 0:
            issues.append(f'{nodes} nodes: OFA-only had no rejected proofs')
    report = dict(complete=summary['complete'] and checks['complete'] and not issues,
                  planned_runs=210, original_matrix_sha256=before,
                  claims_requiring_attention=issues,
                  remaining_limits=[
                      'TBMR is an adaptation. Two declared interpretations cannot establish the authors intended either one.',
                      'The baseline uses modified AODV headers, not a native-AODV build.',
                      'Finite tests do not establish loop freedom, wraparound compatibility or protocol-specific forgery bounds.',
                      'Wireless epoch recovery is tested between direct neighbors. Authenticated multi-hop anchor recovery remains untested.',
                      'Controlled coordinated-witness tests do not cover mobile collusion, Sybil identities or forged recommendations.',
                      'The ESP8266 evidence covers hash loops on one chip. Full-chain storage exceeds its reported free heap.',
                      'Experiments cover three 20-percent-attacker cells, not every original matrix cell.',
                      'Results still require independent inspection and manuscript, response-letter and artifact updates.',
                  ])
    (output / 'HANDOFF.json').write_text(json.dumps(report, indent=2) + '\n')
    lines = ['# Reviewer campaign handoff', '', f"Evidence gates pass: {report['complete']}.", '',
             'Results: SUMMARY.md, summary.json and results.csv.',
             'Focused checks: checks/evidence.json. Full logs: cases/.', '', '## Evidence gaps', '']
    lines += ['- ' + item for item in issues] if issues else ['No missing-exposure gate was triggered.']
    lines += ['', '## Limits retained in the paper', ''] + ['- ' + item for item in report['remaining_limits']]
    (output / 'HANDOFF.md').write_text('\n'.join(lines) + '\n')
    print('Handoff:', output / 'HANDOFF.md', flush=True)
    if issues:
        raise SystemExit(3)


if __name__ == '__main__':
    main()
