"""Run focused reviewer checks against the frozen library."""

import csv
import hashlib
import io
import json
import re
import subprocess

from build import sha


def run(output, environment):
    folder = output / 'checks'
    folder.mkdir(exist_ok=True)
    tasks = []
    for index in range(1, 11):
        for name, count in (('epoch_receive_checks', 39), ('wireless_epoch_recovery', 9),
                            ('sequence_path_checks', 18)):
            tasks.append((name, [f'--run={index}'], count))
        for value, count in (('true', 45), ('false', 44)):
            tasks.append(('corroboration_wifi_checks', [f'--run={index}', '--coordinated=' + value], count))
        for value in ('true', 'false'):
            tasks.append(('replay_blackhole_checks', [f'--run={index}', '--dropping=' + value], 1))
    tasks += [('reputation_checks', [], 15), ('verifier_benchmark', [], None), ('vectors_sizes', [], None),
              ('firmware_vectors', [], None)]
    evidence = []
    for name, arguments, count in tasks:
        suffix = '_'.join(argument.removeprefix('--').replace('=', '_') for argument in arguments)
        path = folder / (name + ('_' + suffix if suffix else '') + '.log')
        command = [str(output / 'build/bin' / name), *arguments]
        with path.open('w') as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                           env=environment, check=True, timeout=180)
        text = path.read_text()
        if count is not None and len(re.findall(r'^PASS ', text, re.M)) != count:
            raise RuntimeError('Assertion count differs: ' + str(path))
        if name == 'replay_blackhole_checks':
            delivered = 10 if '--dropping=true' in arguments else 30
            if f'delivered={delivered} sent=30 replayedReplies=20 authFailures=0 relayConfirmed=0' not in text:
                raise RuntimeError('Replay control differs: ' + str(path))
        if name == 'verifier_benchmark':
            rows = list(csv.DictReader(io.StringIO(text)))
            if len(rows) != 4 or rows[-1]['operation'] != 'invalid_claim_100000' or rows[-1]['accepted'] != '0':
                raise RuntimeError('Verifier benchmark incomplete')
        if name == 'vectors_sizes':
            rows = list(csv.DictReader(io.StringIO(text)))
            hashes = [row for row in rows if row['kind'] == 'hash']
            if len(hashes) != 36:
                raise RuntimeError('Missing hash vectors')
            for variant, seed in enumerate((bytes(8), bytes.fromhex('efcdab8967452301'), bytes(32), bytes(range(32)))):
                value = int.from_bytes(hashlib.sha256(seed).digest()[:8], 'big')
                for index in range(9):
                    matching = [row for row in hashes if row['name'] == str(variant) and row['index'] == str(index)]
                    if len(matching) != 1 or int(matching[0]['value'], 16) != value:
                        raise RuntimeError('C++/Python hash vector mismatch')
                    value = int.from_bytes(hashlib.sha256(value.to_bytes(8, 'little')).digest()[:8], 'big')
            sizes = {row['name']: int(row['value']) for row in rows if row['kind'] == 'size'}
            if sizes != {'0': 29, '1': 33, '2': 61}:
                raise RuntimeError('Packet sizes changed: ' + str(sizes))
        if name == 'firmware_vectors':
            rows = {int(row['index']): int(row['value'], 16) for row in csv.DictReader(io.StringIO(text))}
            if set(rows) != {0, 1, 10000}:
                raise RuntimeError('Missing firmware hash vectors')
            value = int.from_bytes(hashlib.sha256(bytes(range(32))).digest()[:8], 'big')
            for index in range(10001):
                if index in rows and value != rows[index]:
                    raise RuntimeError('ESP8266 header differs from Python at step ' + str(index))
                value = int.from_bytes(hashlib.sha256(value.to_bytes(8, 'little')).digest()[:8], 'big')
        evidence.append(dict(command=command, log=path.name, sha256=sha(path), assertions=count))
        print('FOCUSED', path.stem, 'ok', flush=True)
    for value in ('true', 'false'):
        path = folder / (value + '_measurements.json')
        measurements = json.loads(path.read_text())
        if value == 'true' and measurements['tbmr_excluded_control_rx'] < 2:
            raise RuntimeError('Post-exclusion RREQ/RREP reception was not demonstrated')
        evidence.append(dict(log=path.name, sha256=sha(path)))
    (folder / 'evidence.json').write_text(json.dumps(dict(complete=True, checks=evidence), indent=2) + '\n')
