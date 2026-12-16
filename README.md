# HSDA-ENC — Homomorphic Encryption for Industrial Telemetry Using Raspberry Pi (HSDA v2)

**RV College of Engineering, Bengaluru — V Semester Experiential Learning Project (ACY 2026–27)**  
**Team 27: TECH TITANS** — Vishwanath Madage (`1RV24EC248`), Nishank R (`1RV24EC138`), Someshwar H T (`1RV24EC212`), Vaishnav S (`1RV24EE056`)

## Overview
HSDA v2 is a 5-node bidirectional hardware-token homomorphic telemetry pipeline over the **Signed Finite Field $SFF_{65537}$** ($p = 65537$):

```text
Laptop A ◄─USB─► Classic ESP32 (Node A) ◄─Wi-Fi─► Raspberry Pi 4 Relay ◄─Wi-Fi─► ESP32-S3 (Node B) ◄─USB─► Laptop B
Console.exe         encrypt + decrypt               zero keys, blind math            encrypt + decrypt      Console.exe
```

- **Zero-Key Cloud Relay (`hsda2/pi/`):** Executes blind homomorphic addition $(C_1 + C_2) mod 65537$ and scalar multiplication $(k \cdot C) mod 65537$ with `0` key files on disk (verified live by filesystem audit).
- **HSDA v1 vs. v2 (`hsda2/firmware/hsda_lib.py`):** Upgrades baseline 6-slot matrix encryption to 8-slot randomized nullspace encryption ($C = Q \cdot A + t \cdot F mod 65537$) with HMAC-SHA256 + `(boot, seq)` replay & forgery protection on forwarded packets.
- **Live Attack Lab & Tamper Quarantine:** Demonstrates naive tamper, random corruption, replay, and informed hyperplane forgery live, triggering Red RGB LED + Console Quarantine Alert.
- **Live Paillier-2048 Comparison (`hsda2/tools/paillier_dashboard.py`):** Zero-dependency real 2048-bit Paillier web dashboard for side-by-side benchmarking (`16 B` vs. `512 B` / `1,233` digits — **32x smaller**, **>190x faster encryption**).

## Repository Structure
- `hsda2/firmware/` — Shared MicroPython/CPython crypto (`hsda_lib.py`), ESP32 token loop (`main.py`), board configs
- `hsda2/pi/` — Raspberry Pi 4 zero-key Flask relay & animated dashboard (`relay_server.py`, `dashboard.html`)
- `hsda2/console/` — Windows laptop console app (`console_app.py`, `console_ui.html`, `build_exe.bat`)
- `hsda2/tools/` — Offline keygen (`keygen2.py`), board flasher (`push_board.bat`), live Paillier-2048 CLI & Dashboard
- `hsda2/tests/` — 23 automated end-to-end verification checks (`test_all.py`)
- `deliverables/` — Final PPT, V-Semester EL Report, Portrait Poster, IEEE Conference Paper (PDF & LaTeX), and 300-DPI figures
