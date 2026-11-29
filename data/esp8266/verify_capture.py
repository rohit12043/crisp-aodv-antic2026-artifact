#!/usr/bin/env python3
"""Parse the user-supplied ESP8266 text without changing the capture."""

import csv
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
EXPECTED = {
    'seed_hash_32B': (1000, 1), 'continuity_gap_1': (1000, 1),
    'continuity_gap_10': (500, 10), 'continuity_gap_100': (100, 100),
    'anchor_fallback_10000': (10, 10000), 'chain_generation_10000_hashes': (10, 10001),
}


def main():
    path = HERE / 'serial_user_capture.txt'
    text = path.read_text()
    blocks = re.findall(r'CRISP_OFA_ESP8266_BENCHMARK,v1\s+(.*?)BENCHMARK_COMPLETE', text, re.S)
    assert len(blocks) == 5
    rows = []
    metadata = []
    for capture, block in enumerate(blocks, 1):
        assert 'correctness_check,PASS' in block and ',FAIL' not in block
        fields = {}
        for key in ('chip_id', 'cpu_mhz', 'sdk_version', 'core_version', 'free_heap_before_bytes',
                    'full_chain_storage_required_bytes', 'full_chain_fits_current_free_heap',
                    'sketch_size_bytes', 'free_heap_after_bytes', 'result_sink'):
            match = re.search(r'\b' + key + r',([^\s]+)', block)
            assert match, (capture, key)
            fields[key] = match.group(1)
        assert fields['cpu_mhz'] == '80'
        assert fields['full_chain_fits_current_free_heap'] == 'NO'
        assert int(fields['full_chain_storage_required_bytes']) > int(fields['free_heap_before_bytes'])
        metadata.append(fields)
        for metric, expected in EXPECTED.items():
            matches = re.findall(r'\b' + metric + r',(\d+),(\d+),([\d.]+),(\d+),(\d+),PASS\b', block)
            assert len(matches) == 1, (capture, metric)
            repetitions, steps, mean, minimum, maximum = matches[0]
            assert (int(repetitions), int(steps)) == expected
            assert Decimal(minimum) <= Decimal(mean) <= Decimal(maximum)
            rows.append(dict(capture=capture, metric=metric, repetitions=int(repetitions),
                             hash_steps=int(steps), mean_us=mean, min_us=int(minimum), max_us=int(maximum)))
    assert all(record == metadata[0] for record in metadata)
    summary = {}
    for metric in EXPECTED:
        selected = [row for row in rows if row['metric'] == metric]
        summary[metric] = dict(captures=len(selected), repetitions=sum(row['repetitions'] for row in selected),
                              mean_us=str(sum(Decimal(row['mean_us']) for row in selected) / len(selected)),
                              observed_min_us=min(row['min_us'] for row in selected),
                              observed_max_us=max(row['max_us'] for row in selected))
    with (HERE / 'measurements.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    result = dict(source='User-pasted serial text, received 2026-10-18',
                  capture_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), captures=5,
                  metadata=metadata[0], measurements=summary,
                  limitations=['Exact board model and compiler flags not provided.',
                               'Warm-up ordering not identified, so all five supplied captures are retained.',
                               'Same chip across captures, not five independent boards.',
                               'Hash loops only, not the full routing verifier or full chain allocation.',
                               'Garbling outside complete benchmark frames is excluded from parsing.'])
    (HERE / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
