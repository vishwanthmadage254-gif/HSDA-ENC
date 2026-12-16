# HSDA v2 - bidirectional hardware-token demo

```
Laptop A <-USB-> ESP32 (Node A) <-Wi-Fi-> Raspberry Pi 4 relay <-Wi-Fi-> ESP32-S3 (Node B) <-USB-> Laptop B
 Console.exe      encrypt+decrypt          zero keys, blind add/scale        encrypt+decrypt       Console.exe
```
Both laptops run the same `HSDA-Console.exe`; both tokens run the same `main.py`. Each direction has its own keys.

## Folder
| Path | Goes to |
|---|---|
| `firmware/main.py`, `firmware/hsda_lib.py`, `firmware/config.json` (from `config.example.json`), `keys.json` | **each ESP32** |
| `pi/relay_server.py`, `pi/dashboard.html` | **Raspberry Pi only - nothing else** |
| `console/dist/HSDA-Console.exe` | **both laptops** |
| `tools/keygen2.py`, `keys/` | stays on your PC (never the Pi) |
| `tests/test_all.py` | `python tests/test_all.py` -> 23 checks |

## 1. Keys (once)
```
cd hsda2\keys && python ..\tools\keygen2.py .
```
`keys_A.json` -> ESP32 A as `keys.json`; `keys_B.json` -> ESP32 B as `keys.json`.

## 2. ESP32s (MicroPython)
Flash MicroPython (S3-N16R8: the *ESP32_GENERIC_S3 SPIRAM_OCT* build). Then per board (A: `led_kind":"gpio","led_pin":2`; S3: `"neopixel"`, pin 48):
```
mpremote connect COM9 fs cp firmware/main.py firmware/hsda_lib.py :
mpremote connect COM9 fs cp config.json :config.json
mpremote connect COM9 fs cp keys/keys_A.json :keys.json
```
Edit `config.json` first: Wi-Fi SSID/password (2.4 GHz) and the Pi's IP. Reset the board; it prints `HSDA_READY:{...}`.

## 3. Raspberry Pi 4 (Raspberry Pi OS 64-bit, Oct 2025 = Debian 13)
```
sudo apt install python3-flask
mkdir ~/hsda && cd ~/hsda          # copy relay_server.py + dashboard.html here
python3 relay_server.py            # dashboard: http://<pi-ip>:5000
```
The badge must read `ZERO-KEY AUDIT: 0`. (It flags any `.json`, `.pem`, `.key` or file with "key" in its name in that folder.)

## 4. Laptops
Double-click `HSDA-Console.exe` (needs Edge or Chrome, preinstalled on Windows 11). Press **Auto-detect**, set the relay URL, **Set**. No hardware yet? Put `keys_A.json`/`keys_B.json` next to the exe and use **Software token**. Rebuild: `console\build_exe.bat`.

## 5. Demo script
1. Laptop A sends text, v2, *Send now* -> Laptop B shows it VERIFIED. B replies the same way.
2. A: *Demo: 72 & -15 (hold)*. On the Pi dashboard select both, **Add** -> B shows **57**, Pi shows the per-slot proof and the measured microseconds.
3. Select a delivered message, **Naive tamper** -> B shows TAMPER DETECTED (red flash, LED red).
4. Switch A to **v1**, send ~6 packets, then **Informed forgery** -> B shows a "verified" but altered result: the baseline weakness.
5. Same on **v2** -> `MAC_FAIL`. **Replay** on v2 -> `REPLAY`.

## What is and is not protected (say this to the professor)
* Relay and eavesdroppers never see keys or plaintext (confidentiality).
* v1 detects blind corruption only; an attacker who has captured ~7 ciphertexts can forge undetectably (linear signature) and can replay.
* v2 forwarded packets: HMAC + (boot, seq) catch any modification, forgery and replay (replay memory is lost if the receiver reboots).
* **Aggregated results** (add/scale) cannot carry an HMAC, so only the linear S check protects them. The relay can always compute valid combinations of ciphertexts it holds - that is the point of homomorphic encryption, and also its limit.
* Sender and receiver of a direction share a secret (symmetric-style scheme). Tampering is *detected*, not prevented.
* The ESP32 firmware was written without hardware access; it shares `hsda_lib.py` with the tested simulator, but the board glue (`main.py`: Wi-Fi, LED, serial) needs a first run on real boards.
