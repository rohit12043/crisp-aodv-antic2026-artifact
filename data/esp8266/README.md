# ESP8266 captures

`serial_user_capture.txt` preserves the five captures supplied on 18 October
2026. The garbled text outside the complete benchmark frames is retained.
These are user-supplied hardware measurements. The agent did not operate the
board. Each frame reports a successful correctness check and six passing
measurement groups.

Run `python3 data/esp8266/verify_capture.py` from the paper directory.
The parser writes `measurements.csv` and `summary.json`.

All five captures identify the same chip, 269BC7, at 80 MHz. Averaging their
reported means gives 76.762 microseconds for one continuity hash,
7.582536 milliseconds for 100 hashes and 757.65246 milliseconds for the
10,000-hash anchor loop. Minima and maxima are observed sample extremes.
Individual sample timings and confidence intervals are unavailable.

The free heap is 51,496 bytes. The 80,008-byte full chain does not fit that
reported heap. The benchmark times hash loops without allocating the full
chain. These measurements do not establish full protocol deployment or an
upper bound on invalid-proof verification work.
