# ESP8266 CRISP-OFA benchmark

This sketch measures the SHA-256 hash-chain workload used by CRISP-AODV. It
benchmarks cryptographic processing only, not ns-3, AODV, radio energy, or total
UAV performance. It also reports the storage required by the current 10,001-entry
chain and the board's available heap; it does not allocate the full chain.
The `chain_generation_10000_hashes` row therefore measures hash computation,
not vector allocation or storage writes.

## Run it

1. Install Arduino IDE and add this Boards Manager URL under **Preferences**:
   `https://arduino.esp8266.com/stable/package_esp8266com_index.json`
2. Open **Boards Manager**, install **ESP8266 by ESP8266 Community**, then select
   the exact ESP8266 board and its serial port.
3. Open `esp8266_ofa_benchmark.ino`. Keep `crisp_sha256.h` in the same folder.
4. Set **CPU Frequency** to `80 MHz`, compile, and upload. No external library or
   Wi-Fi connection is required.
5. Open **Serial Monitor** at `115200` baud. Reset the board once if output does
   not begin automatically.
6. Wait for `BENCHMARK_COMPLETE`, then save the complete output as a text file.
   Also save the Arduino compile summary showing flash and global-memory usage.

Send back three items: the Serial Monitor output, compile summary, and exact
board name selected in Arduino IDE. A valid run must show
`correctness_check,PASS` and `PASS` for every measured row. Do not use timing
rows from a run that reports `FAIL` or resets before completion.

Run the benchmark three times after one warm-up run. Keep the ESP8266 powered
from the same USB port, close other Serial Monitor applications, and do not
change CPU frequency between runs.
