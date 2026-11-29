#!/usr/bin/env python3
"""Run frozen reviewer experiments and retain logs, metrics and hashes."""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import csv
import fcntl
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import time

import numpy as np
from scipy.stats import t

from build import build, sha
from focused import run as run_focused


MODES = ('full', 'tbmr', 'tbmr_literal', 'ofa_only', 'ofa_off', 'replay_only', 'modified_aodv')
STOP = threading.Event()


def write(path, value):
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')
    temporary.replace(path)


def parse(path):
    values = dict((key.strip(), value.strip()) for key, value in
                  re.findall(r'^\s+([^:\n]+):\s+([^\n]+)$', path.read_text(), re.M))
    required = ('pdrPercent', 'txPackets', 'rxPackets', 'avgDelayMs', 'routeFlaps', 'attackDroppedPackets',
                'attackForgedReplies', 'crispAuthFailures')
    result = {key: float(values[key]) for key in required}
    if any(not math.isfinite(value) or value < 0 for value in result.values()):
        raise RuntimeError('Missing or invalid simulation metrics')
    if result['rxPackets'] > result['txPackets'] or not 0 <= result['pdrPercent'] <= 100:
        raise RuntimeError('Packet accounting is inconsistent')
    return result


def layout(nodes, attack):
    count = nodes * attack // 100
    choices = []
    for groups in range(1, count + 1):
        if count % groups: continue
        size = count // groups
        if nodes // 4 + (groups - 1) * max(size, nodes // 8) + size <= nodes:
            choices.append((groups, size))
    if not choices: raise ValueError('Cannot place attackers without overlap')
    return max(choices)


def environment(output):
    return dict(os.environ, LD_LIBRARY_PATH=str(output / 'build/lib'))


def frozen_ok(output, manifest):
    for relative, checksum in manifest['outputs'].items():
        if sha(output / 'build' / relative) != checksum:
            raise RuntimeError('Frozen input changed: ' + relative)


def one(output, case, options, deadline):
    folder = output / 'cases' / case['key']
    folder.mkdir(parents=True, exist_ok=True)
    record = folder / 'record.json'
    if record.exists():
        cached = json.loads(record.read_text())
        if cached.get('status') == 'ok':
            for relative, checksum in cached['files'].items():
                if sha(folder / relative) != checksum: raise RuntimeError('Saved output changed: ' + str(folder))
            return cached
        if cached.get('status') != 'interrupted' and not options.retry_failed:
            raise RuntimeError('Previous case did not pass. Inspect it before using --retry-failed: ' + str(folder))
        archived = output / 'attempts' / (case['key'] + '_' + str(time.time_ns()))
        archived.parent.mkdir(exist_ok=True)
        folder.rename(archived)
        folder.mkdir()
    if STOP.is_set() or time.monotonic() >= deadline:
        return {**case, 'status': 'deferred'}
    groups, colluders = layout(case['nodes'], case['attack'])
    command = [str(output / 'build/bin/reviewer'), '--researchMode=' + case['mode'],
               '--researchOutput=' + str(folder / 'trace'), '--numNodes=' + str(case['nodes']),
               '--numGroups=' + str(groups), '--colludersPerGroup=' + str(colluders),
               '--dropRate=1', '--rngRun=' + str(case['run']), '--simTime=' + str(options.sim_time),
               '--enableMobilityFilterAodv=false', '--reciprocalRs=' + str(options.reciprocal_rs).lower(),
               '--researchBudget=' + str(options.budget), '--watchdogTimeout=' + str(options.timeout)]
    started = time.monotonic()
    result = {**case, 'command': command}
    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
        try:
            with subprocess.Popen(command, stdout=stdout, stderr=stderr, env=environment(output),
                                  start_new_session=True) as process:
                interrupted = False
                timed_out = False
                while process.poll() is None:
                    interrupted = STOP.is_set() or time.monotonic() >= deadline
                    timed_out = time.monotonic() - started >= options.case_timeout
                    if interrupted or timed_out:
                        os.killpg(process.pid, signal.SIGTERM)
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid, signal.SIGKILL)
                            process.wait()
                        break
                    time.sleep(0.2)
                if interrupted:
                    raise InterruptedError('Stopped by user or campaign time limit. Partial outputs retained.')
                if timed_out:
                    raise RuntimeError('Case exceeded --case-timeout')
                if process.returncode: raise RuntimeError('Simulator returned ' + str(process.returncode))
            metrics = parse(folder / 'stdout.log')
            metrics['application_packets_not_received'] = metrics['txPackets'] - metrics['rxPackets']
            measurements = json.loads((folder / 'trace_measurements.json').read_text())
            if len(measurements['attackers']) != case['nodes'] * case['attack'] // 100:
                raise RuntimeError('Wrong attacker count')
            if case['mode'] == 'ofa_only':
                assert measurements['stage1_calls'] == 0 and measurements['observations'] == 0
            if case['mode'] == 'replay_only':
                assert measurements['replay_tx'] == metrics['attackForgedReplies']
                measurements['accepted_replay_observed'] = measurements['replay_first_hop_accepts'] > 0
            result.update(status='ok', metrics=metrics, measurements=measurements)
        except InterruptedError as error:
            result.update(status='interrupted', error=str(error))
        except (RuntimeError, AssertionError, subprocess.TimeoutExpired, ValueError, KeyError, OSError) as error:
            result.update(status='failed', error=str(error))
    result['wall_seconds'] = time.monotonic() - started
    result['files'] = {path.name: sha(path) for path in folder.iterdir() if path.is_file() and path.name != 'record.json'}
    write(record, result)
    print(case['key'], result['status'], round(result['wall_seconds'], 1), result.get('error', ''), flush=True)
    return result


def summarize(output, cases, manifest):
    records = []
    for case in cases:
        path = output / 'cases' / case['key'] / 'record.json'
        if path.exists(): records.append(json.loads(path.read_text()))
    good = [record for record in records if record['status'] == 'ok']
    groups = {}
    for record in good:
        groups.setdefault((record['nodes'], record['attack'], record['mode']), []).append(record['metrics']['pdrPercent'])
    summary = []
    for (nodes, attack, mode), values in sorted(groups.items()):
        values = np.asarray(values)
        halfwidth = float(t.ppf(0.975, len(values) - 1) * values.std(ddof=1) / math.sqrt(len(values))) if len(values) > 1 else None
        selected = [record for record in good if (record['nodes'], record['attack'], record['mode']) == (nodes, attack, mode)]
        metric_summaries = {}
        combined = [{**record['metrics'], **record['measurements']} for record in selected]
        for key in combined[0]:
            numbers = [row.get(key) for row in combined]
            if not all(isinstance(value, (int, float)) and not isinstance(value, bool) for value in numbers): continue
            samples = np.asarray(numbers, dtype=float)
            width = float(t.ppf(.975, len(samples) - 1) * samples.std(ddof=1) / math.sqrt(len(samples))) if len(samples) > 1 else None
            metric_summaries[key] = dict(mean=float(samples.mean()), ci95_halfwidth=width)
        summary.append(dict(nodes=nodes, attack=attack, mode=mode, count=len(values),
                            mean=float(values.mean()), ci95_halfwidth=halfwidth, metrics=metric_summaries))
    contrasts = []
    for nodes, attack in sorted({(case['nodes'], case['attack']) for case in cases}):
        for mode in ('tbmr', 'tbmr_literal', 'ofa_only', 'ofa_off', 'modified_aodv'):
            first = groups.get((nodes, attack, 'full'), [])
            second = groups.get((nodes, attack, mode), [])
            expected_first = sum(case['nodes'] == nodes and case['attack'] == attack and case['mode'] == 'full' for case in cases)
            expected_second = sum(case['nodes'] == nodes and case['attack'] == attack and case['mode'] == mode for case in cases)
            if len(first) < 2 or len(second) < 2 or len(first) != expected_first or len(second) != expected_second: continue
            blocks_first = {row['run']: row['metrics']['pdrPercent'] for row in good
                            if (row['nodes'], row['attack'], row['mode']) == (nodes, attack, 'full')}
            blocks_second = {row['run']: row['metrics']['pdrPercent'] for row in good
                             if (row['nodes'], row['attack'], row['mode']) == (nodes, attack, mode)}
            if blocks_first.keys() != blocks_second.keys():
                raise RuntimeError('Run-index blocks differ across comparator modes')
            differences = np.asarray([blocks_first[index] - blocks_second[index] for index in sorted(blocks_first)])
            difference = float(differences.mean())
            standard_error = float(differences.std(ddof=1) / math.sqrt(len(differences)))
            halfwidth = float(t.ppf(.975, len(differences) - 1) * standard_error)
            probability = float(2 * t.sf(abs(difference / standard_error), len(differences) - 1)) if standard_error else (1.0 if difference == 0 else 0.0)
            bootstrap = np.random.default_rng(5173).choice(differences, size=(10000, len(differences))).mean(axis=1)
            contrasts.append(dict(nodes=nodes, attack=attack, contrast='full-' + mode, difference_pp=difference,
                                  matched_run_indices=sorted(blocks_first),
                                  unadjusted_ci95=[difference - halfwidth, difference + halfwidth],
                                  unadjusted_bootstrap_ci95=np.quantile(bootstrap, [.025, .975]).tolist(), p=probability))
    if len(good) == len(cases):
        running = 0
        for rank, contrast in enumerate(sorted(contrasts, key=lambda item: item['p'])):
            running = max(running, min(1, (len(contrasts) - rank) * contrast['p']))
            contrast['holm_p'] = running
    frozen_ok(output, manifest)
    status = dict(complete=len(good) == len(cases), passed=len(good), planned=len(cases),
                  failed=[record['key'] for record in records if record['status'] == 'failed'],
                  interrupted=[record['key'] for record in records if record['status'] == 'interrupted'],
                  build_manifest_sha256=sha(output / 'build/build.json'), groups=summary, contrasts=contrasts,
                  contrast_scope='Paired t contrasts block on the same run index and explicit stream allocation. Intervals and 10,000-resample percentile bootstrap intervals are unadjusted. Holm covers every scheduled full-minus-comparator contrast and is emitted only after all cases pass. Equal mobility trajectories are not asserted.',
                  method='TBMR adaptation with declared choices in build/source/README.md')
    write(output / 'summary.json', status)
    with (output / 'results.csv').open('w', newline='') as stream:
        columns = ['nodes', 'attack', 'mode', 'run', 'pdrPercent', 'txPackets', 'rxPackets', 'avgDelayMs', 'application_packets_not_received', 'routeFlaps', 'attackDroppedPackets', 'attackForgedReplies', 'crispAuthFailures', 'honest_observer_union_tp', 'honest_observer_union_fp', 'honest_observer_union_recall', 'honest_observer_union_precision', 'control_tx', 'aodv_payload_bytes', 'trust_report_tx', 'trust_report_payload_bytes', 'watchdog_forwarded', 'watchdog_timeouts', 'replay_tx', 'replay_first_hop_accepts', 'replay_first_hop_rejects', 'replay_cache_waits']
        writer = csv.DictWriter(stream, columns, extrasaction='ignore')
        writer.writeheader()
        for record in good: writer.writerow({**record, **record['metrics'], **record['measurements']})
    lines = ['# Reviewer experiment results', '', f"Complete: {status['complete']}. Passed: {len(good)}/{len(cases)}.", '',
             'TBMR is an adaptation with declared equation and observation choices. See build/source/README.md.', '',
             '| Nodes | Attack % | Mode | Runs | Mean PDR % | 95% half-width |', '|---|---|---|---|---|---|']
    for group in summary:
        lines.append(f"| {group['nodes']} | {group['attack']} | {group['mode']} | {group['count']} | {group['mean']:.3f} | {group['ci95_halfwidth']} |")
    (output / 'SUMMARY.md').write_text('\n'.join(lines) + '\n')
    return status


def checks(output, manifest):
    folder = output / 'checks'
    folder.mkdir(exist_ok=True)
    for dropping in ('true', 'false'):
        command = [str(output / 'build/bin/checks'), '--dropping=' + dropping, '--output=' + str(folder / dropping)]
        with (folder / (dropping + '.log')).open('w') as log:
            result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, env=environment(output))
        if result.returncode: raise RuntimeError('Focused checks failed. See ' + str(folder / (dropping + '.log')))
        measurements = json.loads((folder / (dropping + '_measurements.json')).read_text())
        expected = (10, 20) if dropping == 'true' else (30, 0)
        assert (measurements['watchdog_forwarded'], measurements['watchdog_timeouts']) == expected
        print((folder / (dropping + '.log')).read_text().strip(), flush=True)
    frozen_ok(output, manifest)
    run_focused(output, environment(output))
    frozen_ok(output, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cells', default='40:20,60:20,80:20')
    parser.add_argument('--modes', default=','.join(MODES))
    parser.add_argument('--runs', type=int, default=10)
    parser.add_argument('--start-run', type=int, default=1)
    parser.add_argument('--workers', type=int, default=3)
    parser.add_argument('--sim-time', type=float, default=150)
    parser.add_argument('--hours', type=float, default=5.5)
    parser.add_argument('--case-timeout', type=float, default=2400)
    parser.add_argument('--reciprocal-rs', action='store_true')
    parser.add_argument('--budget', type=int, default=100)
    parser.add_argument('--timeout', type=float, default=1)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--retry-failed', action='store_true')
    options = parser.parse_args()
    if options.runs < 1 or options.start_run < 1 or not 1 <= options.workers <= 16 or options.budget < 5:
        parser.error('Invalid run, worker or budget count')
    if any(not math.isfinite(value) or value <= 0 for value in (options.hours, options.case_timeout, options.sim_time, options.timeout)):
        parser.error('Times must be finite and positive')
    cells = [tuple(map(int, item.split(':'))) for item in options.cells.split(',')]
    if len(set(cells)) != len(cells) or any(nodes not in (40, 60, 80) or attack not in (10, 20, 30) for nodes, attack in cells):
        parser.error('Use distinct cells with 40/60/80 nodes and 10/20/30 percent attackers')
    modes = options.modes.split(',')
    if len(set(modes)) != len(modes) or any(mode not in MODES for mode in modes): parser.error('Invalid modes')
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    lock_path = output / 'RUNNING'
    lock = lock_path.open('a+')
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise RuntimeError('Another runner holds ' + str(lock_path))
    lock.seek(0)
    lock.truncate()
    lock.write(str(os.getpid()))
    lock.flush()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda received, frame: STOP.set())
    try:
        manifest = build(output / 'build')
        if options.build_only: return
        checks(output, manifest)
        if options.check: return
        cases = [dict(key=f'n{nodes}_a{attack}_{mode}_r{run:02d}', nodes=nodes, attack=attack, mode=mode, run=run)
                 for run in range(options.start_run, options.start_run + options.runs)
                 for nodes, attack in cells for mode in modes]
        plan = dict(cases=cases, sim_time=options.sim_time, reciprocal_rs=options.reciprocal_rs,
                    budget=options.budget, timeout=options.timeout, build_manifest_sha256=sha(output / 'build/build.json'))
        plan_path = output / 'plan.json'
        if plan_path.exists() and json.loads(plan_path.read_text()) != plan:
            raise RuntimeError('Plan changed. Select a new output folder.')
        write(plan_path, plan)
        deadline = time.monotonic() + options.hours * 3600
        with ThreadPoolExecutor(max_workers=options.workers) as executor:
            remaining = iter(cases)
            active = set()
            while True:
                while len(active) < options.workers and not STOP.is_set() and time.monotonic() < deadline:
                    case = next(remaining, None)
                    if case is None: break
                    active.add(executor.submit(one, output, case, options, deadline))
                if not active: break
                finished, active = wait(active, return_when=FIRST_COMPLETED)
                for future in finished:
                    try:
                        record = future.result()
                    except Exception:
                        STOP.set()
                        raise
                    if record['status'] == 'failed':
                        STOP.set()
                        print('FAILED:', record['key'], record['error'], flush=True)
        summary = summarize(output, cases, manifest)
        print(json.dumps({key: summary[key] for key in ('complete', 'passed', 'planned', 'failed')}, indent=2))
        if summary['failed']: raise SystemExit(1)
        if not summary['complete']: raise SystemExit(2)
    finally:
        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        lock.close()


if __name__ == '__main__':
    main()
