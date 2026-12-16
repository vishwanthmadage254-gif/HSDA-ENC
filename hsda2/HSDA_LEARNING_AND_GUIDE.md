# HSDA project - everything we learned, built and how to run it

Project folder: `E:\PROJECT\hsda2\`   (original guide: `E:\PROJECT\hsda_complete_learning_method_upgraded_demo_guide.md`)

---

# PART A - What we learned

## A1. What HSDA is
**Homomorphic Signed Data Aggregation**: an untrusted cloud node (the Raspberry Pi) can add or scale encrypted numbers **without any key and without seeing plaintext**; only the receiving token can decrypt.

```
Laptop A -USB- ESP32 (Node A) -Wi-Fi- Raspberry Pi 4 relay -Wi-Fi- ESP32-S3 (Node B) -USB- Laptop B
 Console.exe   encrypt+decrypt         zero keys, blind math           encrypt+decrypt     Console.exe
```
Hardware: 2 laptops, 2 ESP32 (classic = node A, ESP32-S3 = node B), 1 Raspberry Pi 4 Model B.

## A2. The maths (signed finite field, p = 65537)
- Encode a signed integer x as `g = x mod 65537`; decode `g > 32768  ->  g - 65537`.
- A packet is 6 slots: `Q = [g1, g2, g3, g4, R, S]`
  - `R` random nonce per packet (same reading encrypts differently each time).
  - `S = 1*g1 + 2*g2 + 3*g3 + 4*g4 + 5*R  (mod p)` is a linear integrity signature.
- Because everything is linear: `(C1 + C2) mod p` decrypts to `Q1 + Q2` and `(k*C) mod p` decrypts to `k*Q`, and `S` stays correct after those operations.
- Text uses slot g1 = `-1000` as a flag and 3 ASCII characters per packet.

### Schemes in the new system
| | v1 (baseline) | v2 (hardened) |
|---|---|---|
| Encrypt | `C = Q.E mod p` (6x6 E) | `C = Q.A + t.F mod p`, fresh random `t` per packet (8-slot ciphertext) |
| Decrypt | `Q = C.D`, `D = E^-1` | `Q = C.D` (D is 8x6) |
| Integrity on forwarded packets | signature S only | S **+ HMAC-SHA256 tag + (boot, seq)** |
| Integrity on aggregated results | S only | S only (an HMAC cannot survive addition) |

## A3. Corrections to the original guide (important - tell your professor)
1. **"The sender holds only E so it cannot decrypt" is false for the original scheme.** E and D are both 6x6 and `D = E^-1`, so whoever has E can compute D. (Verified in Python.) In v2 the sender needs `A` and `F`, which also reveal `D`. The real isolation is: the Pi and any attacker hold no keys, and each token can only read the direction addressed to it (A->B and B->A have separate keys).
2. **The linear signature S is forgeable by an informed attacker.** Every valid ciphertext lies on a hyperplane (because S is linear). After capturing about 5 ciphertexts (v1) or 7 (v2) the relay can compute the hyperplane normal and craft a change that still passes the S check. Verified: the altered data was accepted as "verified".
   - The original "99.9985% detection" claim only holds for blind tampering.
   - My first idea (longer ciphertext fixes it) was **wrong** - any linear check has this property. v2 fixes it for *forwarded* packets with an HMAC + sequence number instead.
3. **Aggregated results can never carry an HMAC**, so only the linear check protects them. A relay can always compute valid combinations of ciphertexts it holds; that is the point of homomorphic encryption and also its limit.
4. **Paillier-2048 ciphertexts are 512 bytes** (4096 bits mod n^2), not 2048 bytes.
5. **Most numbers on the old dashboard were hardcoded.** The new one measures: Pi operation time, ESP32 encrypt/decrypt time, and a Paillier-2048 modexp on the Pi's CPU. AES stays a labelled reference value.
6. **Wording:** the system is **tamper-evident** (tampering is detected), not tamper-proof. An attacker does not "get wrong info"; the receiver refuses to display it.
7. Replay: v1 cannot detect it; v2 does (receiver memory is lost if it reboots).

## A4. Security summary (say this honestly)
- Relay/eavesdroppers: no keys, no plaintext.
- v1: detects blind corruption only. Informed forgery and replay succeed.
- v2 forwarded packets: any modification, forgery or replay is rejected.
- Aggregated results: only the linear S check.
- Sender and receiver of one direction share a secret (symmetric-style). The relay has no login and uses plain HTTP: demo on a private hotspot only.

---

# PART B - What was built

| Path (under `E:\PROJECT\hsda2\`) | Purpose | Goes to |
|---|---|---|
| `firmware\main.py`, `hsda_lib.py` | Same code on both ESP32s (encrypt, decrypt, verify, Wi-Fi, LED) | each ESP32 |
| `firmware\config_A.json`, `config_B.json` | Per-board Wi-Fi, Pi IP, LED type | each ESP32 (as `config.json`) |
| `keys\keys_A.json`, `keys_B.json` | Per-direction keys, v1 + v2 | ESP32 A / ESP32 B (as `keys.json`) |
| `tools\keygen2.py` | Generate new keys | stays on the PC |
| `tools\push_board.bat` | Copies firmware + config + keys to a board | run on the PC |
| `pi\relay_server.py`, `dashboard.html` | The untrusted relay + live dashboard | **Raspberry Pi only** |
| `console\dist\HSDA-Console.exe` | One app for both laptops | both laptops |
| `console\console_app.py`, `console_ui.html`, `build_exe.bat` | Source of the exe | stays on the PC |
| `tests\test_all.py` | 23 automated checks | PC |
| `PI_SETUP.md`, this file | Guides | - |

**What the tools do**
- **Console exe:** auto-detects the ESP32 COM port; send text / sensor value / data line; receive and verify; Load-keys button + Software token mode (works with no hardware); relay status; red alarm on tamper.
- **Relay dashboard:** live pipeline animation; message pool with Add / Scalar multiply / Release; attacker console (naive tamper, random corruption, replay, informed forgery) with a "what the attacker has learned" meter; per-slot proof table; charts; zero-key audit badge.

**What was tested:** crypto + relay unit tests (23 pass); live run of the real relay and two real console processes (text A->B, line B->A, blind add 72 + (-15) = 57, naive/random tamper detected, v1 forgery undetected, v2 forgery -> MAC_FAIL, v2 replay -> REPLAY); the exe starts and serves its UI.
**Not tested:** the ESP32 board glue (`main.py`: Wi-Fi, LED, serial) has never run on real hardware. Expect one or two small first-run fixes; paste any traceback.

---

# PART C - Step-by-step guide

Convention: **"on the laptop"** = PowerShell on your Windows PC. **"on the Pi"** = in the SSH window connected to the Pi. Replace anything in `<angle brackets>` with your real value.

## Step 0 - Dry run with no hardware (done)
Relay on the laptop (`python relay_server.py`), two copies of the exe, **Load keys...** + **Software token**, send a message, add 72 and -15 -> 57.

## Step 1 - Edit the two config files
`E:\PROJECT\hsda2\firmware\config_A.json` and `config_B.json` (Notepad):
- `"ssid"` / `"password"`: your hotspot (must be **2.4 GHz**).
- `"pi"`: the Pi's IP (you get it in Step 4).
- Leave the LED lines: A uses GPIO 2 (plain LED), B uses GPIO 48 (RGB; some S3 boards use 38).

## Step 2 - MicroPython on the boards
```
pip install esptool mpremote
mpremote connect COM9 exec "print('hello')"      # prints hello = already OK
```
If not: download `ESP32_GENERIC` (classic) and `ESP32_GENERIC_S3` **SPIRAM_OCT** (S3-N16R8) from micropython.org/download, then
```
esptool --chip esp32   --port COM9  erase_flash
esptool --chip esp32   --port COM9  write_flash -z 0x1000 <esp32>.bin
esptool --chip esp32s3 --port COM10 erase_flash
esptool --chip esp32s3 --port COM10 write_flash -z 0x0 <esp32s3>.bin
```
(S3 not detected: hold BOOT while plugging in.)

## Step 3 - Put the firmware on each board
```
cd E:\PROJECT\hsda2\tools
.\push_board.bat COM9 A
.\push_board.bat COM10 B
```
In PowerShell you **must** type `.\` before the script name. Use your real COM numbers. Close Thonny / any serial monitor first.

## Step 4 - Raspberry Pi 4
Full detail is in `PI_SETUP.md`. Short version:

### 4.1 Find the Pi's IP
- On the laptop: `ping raspberrypi.local`, or look at the hotspot's connected-devices list, or on the Pi (monitor + keyboard) run `hostname -I`.

### 4.2 Log in from the laptop
```
ssh <username>@<PI_IP>
```
Type `yes` the first time, then your password (it shows nothing while you type - normal). The prompt `username@raspberrypi:~ $` means you are on the Pi.

### 4.3 Install Flask (on the Pi)
```
sudo apt update
sudo apt install -y python3-flask
```
(Use `apt`, not `pip`: pip is blocked on this OS version.)

### 4.4 HOW TO COPY THE FILES (on the laptop, not on the Pi)
`scp` is "copy over SSH". Open a **new** PowerShell window on the laptop (not the one logged into the Pi) and run these two commands:
```
ssh <username>@<PI_IP> mkdir -p hsda
scp E:\PROJECT\hsda2\pi\relay_server.py E:\PROJECT\hsda2\pi\dashboard.html <username>@<PI_IP>:~/hsda/
```
- First line creates the folder `~/hsda` on the Pi. Second line copies exactly two files into it.
- It asks for the Pi password each time. `100%` next to each file name means it worked.
- Example with real values: `scp E:\PROJECT\hsda2\pi\relay_server.py E:\PROJECT\hsda2\pi\dashboard.html pi@192.168.43.57:~/hsda/`
- No command line? Use **WinSCP** (free): connect to the Pi, drag the two files into `/home/<username>/hsda`.
- Do **not** copy `keys_A.json`, `keys_B.json` or `keygen2.py` to the Pi.

Check on the Pi: `ls ~/hsda` shows only `dashboard.html` and `relay_server.py`.

### 4.5 Run the relay (on the Pi)
```
cd ~/hsda
python3 relay_server.py
```
You should see the audit box with `flagged : 0`. Leave this window open (Ctrl+C stops it). On the laptop open `http://<PI_IP>:5000` - the dashboard shows `ZERO-KEY AUDIT: 0`.

### 4.6 WHY AND HOW TO FIX THE PI'S IP (the part that was unclear)
**The problem.** Each ESP32's `config.json` contains the Pi's address, e.g. `"pi": "192.168.43.57"`. A hotspot or router hands out addresses automatically and may give the Pi a **different** one next time (especially phone hotspots). Then the boards look at the old address and cannot find the Pi. "Fixing the IP" just means making the Pi keep the same address.

**Choose ONE of these three (easiest first):**

**Option 1 - Do nothing, just check each time (simplest, no risk).**
Before each demo run `hostname -I` on the Pi. If the number is the same as in `config_A.json`/`config_B.json`, you are fine. If it changed, edit the `"pi"` line in both config files and run `.\push_board.bat COM9 A` and `.\push_board.bat COM10 B` again.

**Option 2 - Reserve the address in the router (best, if you have a router).**
Open the router's admin page, find "DHCP reservation" / "Address reservation" / "Static lease", pick the Pi (by its name `raspberrypi` or MAC address) and assign it an address. Phone hotspots usually do not have this.

**Option 3 - Set a static IP on the Pi with the text menu (works with a phone hotspot).**
On the Pi:
1. Note the three things you need:
   ```
   hostname -I              # your address, e.g. 192.168.43.57
   ip route | grep default  # the number after "via" is the gateway, e.g. 192.168.43.1
   ```
   Pick the address you want to keep. Use the same first three numbers as now (192.168.43.x) and a high last number such as `.200`. Check nobody has it: `ping 192.168.43.200` from the laptop should time out.
2. Run `sudo nmtui` (a blue text menu; use arrow keys, Tab and Enter).
3. Choose **Edit a connection** -> select your Wi-Fi connection (or "Wired connection 1" if you use a cable).
4. Next to **IPv4 CONFIGURATION** press Enter and choose **Manual**, then **Show**.
5. Fill in:
   - **Addresses:** `192.168.43.200/24` (your chosen address, then `/24`)
   - **Gateway:** the number from `ip route` (e.g. `192.168.43.1`)
   - **DNS servers:** the same gateway, and add `8.8.8.8`
6. Tab down to **OK**, Enter, then **Back**.
7. Choose **Activate a connection**, select the same connection, press Enter to deactivate, then Enter again to activate.
8. Your SSH window will freeze because the address changed. Close it and log in again with the **new** address: `ssh <username>@192.168.43.200`.
9. Confirm with `hostname -I`.
10. Put this new address in `"pi"` in both config files and push both boards again (Step 3).

If you get locked out (cannot reach the Pi): connect a monitor and keyboard, run `sudo nmtui` again and set IPv4 back to **Automatic**.

**Note:** `raspberrypi.local` does not work in the ESP32 `config.json`; always use the numeric address.

### 4.7 Start the relay automatically at boot (optional)
```
sudo nano /etc/systemd/system/hsda-relay.service
```
Paste (change `pi` to your username in the three places):
```
[Unit]
Description=HSDA zero-key relay
After=network-online.target
Wants=network-online.target

[Service]
User=pi
WorkingDirectory=/home/pi/hsda
ExecStart=/usr/bin/python3 -u /home/pi/hsda/relay_server.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
```
Save with Ctrl+O, Enter, Ctrl+X. Stop any manual run first (Ctrl+C), then:
```
sudo systemctl daemon-reload
sudo systemctl enable --now hsda-relay
systemctl status hsda-relay
```
Restart / log: `sudo systemctl restart hsda-relay`, `journalctl -u hsda-relay -f`.

## Step 5 - Check each board alone
```
mpremote connect COM9 repl
```
Press the board's reset button. Expect: `HSDA_READY:{"node": "A", ... "wifi": true, "ip": "192.168...."}`. Leave with **Ctrl+X** (the REPL blocks the port otherwise).
- `"wifi": false` -> wrong SSID/password or 5 GHz network.
- A Python traceback -> copy it to me.
Then the Pi dashboard dots for Token A / Token B should turn **green**.

## Step 6 - Connect the laptops
1. Copy `E:\PROJECT\hsda2\console\dist\HSDA-Console.exe` to each laptop (USB stick is fine). Windows may warn "unknown publisher": **More info -> Run anyway**.
2. Plug in each board (A -> Laptop A, B -> Laptop B).
3. In the app press **Auto-detect**, type `http://<PI_IP>:5000` in the relay box, press **Set**.
4. All three chips (token, Wi-Fi, relay) should be green; the header shows "Node A" / "Node B".

## Step 7 - The demo
1. **Basic:** A: v2 + Send now, type text, Encrypt & send -> B shows VERIFIED. Send one back.
2. **Blind add:** A: *Demo: 72 & -15 (hold)*. On the Pi dashboard tick both rows -> **Add two** -> B shows **57**, Pi shows the per-slot proof and microseconds.
3. **Tamper:** tick a delivered message -> **Naive tamper** -> B: red TAMPER DETECTED, LED red.
4. **Baseline weakness:** switch A to **v1**, send ~6 values, select one -> **Informed forgery** -> B shows "VERIFIED" with altered data.
5. **Hardened:** same on **v2** -> `HMAC mismatch`. **Replay** on v2 -> `REPLAY`.

---

# PART D - Troubleshooting

| Symptom | Fix |
|---|---|
| `push_board.bat is not recognized` | Type `.\push_board.bat COM9 A` (PowerShell needs `.\`). |
| `push_board.bat` FAILED | Wrong COM port, port in use (Thonny / open `mpremote repl`), or MicroPython not installed. |
| "Failed to fetch" in the console | The app's background process stopped. Close the window, start the exe again (check Task Manager for a leftover `HSDA-Console.exe`). |
| Auto-detect finds nothing | REPL still open, `main.py` not on the board (re-run `push_board.bat`), or bad USB cable (needs data). |
| Wi-Fi chip grey | Wrong SSID/password, or 5 GHz only. |
| Relay chip red / `TX error: relay unreachable` | Relay not running, wrong IP in app or `config.json`, or hotspot "client isolation" on. |
| Pi dashboard dots grey | Boards cannot reach the Pi: check `"pi"` IP and that all are on the same network. |
| Everything rejected | Wrong keys on a board. A must carry `keys_A.json`, B `keys_B.json` (the push script does this). |
| LED dark on B | Try `"led_pin": 38` in `config_B.json`, push again. |
| Zero-key badge not 0 | A `.json`/`.pem`/`.key` or "key"-named file is in `~/hsda`; delete it. |
| `ModuleNotFoundError: flask` | `sudo apt install -y python3-flask` |
| Port 5000 busy | `sudo systemctl stop hsda-relay` or find it with `ss -ltnp | grep 5000`. |
| Pi stopped being found after a day | Its IP changed: see 4.6. |

---

# PART E - Likely questions from the professor

| Question | Honest answer |
|---|---|
| Why not AES? | The relay would have to decrypt, so it would see plaintext. |
| Why not Paillier? | Slow big-integer math on a microcontroller; ciphertexts are 512 bytes. Used as a baseline. |
| Is it really fully homomorphic? | It supports addition and scalar multiplication on a matrix construction; it is not lattice FHE with bootstrapping. |
| What stops tampering? | Nothing prevents it; it is **detected**: S catches blind corruption, v2's HMAC + sequence catches forgery and replay on forwarded packets. |
| Weakness? | Aggregated results rely on a linear signature an informed relay can forge; the scheme is symmetric-style and linear (known-plaintext concerns), and the security proof from the paper was not verified by us. |
| Contribution? | Running it on MCU hardware tokens with a real network demo, measured numbers, and an attack lab that shows where the check works and where it does not. |
