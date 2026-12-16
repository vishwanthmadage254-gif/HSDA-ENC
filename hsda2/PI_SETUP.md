# Step 4 - Raspberry Pi 4 relay setup (detailed)

The Pi is the **untrusted cloud node**: it runs `relay_server.py`, stores ciphertext, adds/scales it blindly and serves the dashboard. It must never hold key files.

Throughout this guide `pi` is the username and `raspberrypi.local` the hostname. If you chose different ones in Raspberry Pi Imager, use yours.

---

## 0. What you need
- Raspberry Pi 4 Model B, power supply, microSD card (16 GB+).
- Raspberry Pi OS **64-bit** (the October 2025 release is based on Debian 13 "Trixie", Python 3.13).
- The **same 2.4 GHz Wi-Fi network** (or router) the two ESP32 boards and both laptops use. ESP32s cannot join 5 GHz-only networks.
- From this project, only two files go to the Pi:
  - `E:\PROJECT\hsda2\pi\relay_server.py`
  - `E:\PROJECT\hsda2\pi\dashboard.html`

> Never copy `keys_A.json`, `keys_B.json` or `keygen2.py` to the Pi. The zero-key audit badge would turn red.

---

## 1. Install the OS (skip if the Pi already boots Raspberry Pi OS 64-bit)
1. Install **Raspberry Pi Imager** on your laptop.
2. Choose device **Raspberry Pi 4**, OS **Raspberry Pi OS (64-bit)**. "Lite" is fine and lighter; the full desktop also works.
3. Choose your SD card, press **Next**, then **Edit Settings** (OS customisation) and fill in:
   - **Hostname:** `raspberrypi` (or your choice)
   - **Username / password:** e.g. `pi` plus a password you will remember
   - **Wi-Fi:** your hotspot's SSID and password, and your country code. Skip this if the Pi will use an Ethernet cable.
   - **Services -> Enable SSH** with password authentication.
4. Write the card, put it in the Pi and power it on. First boot takes 1-2 minutes.

**Check:** the Pi's green LED flickers, then settles.

---

## 2. Find the Pi's IP address
Try, in this order:
1. From your laptop (PowerShell): `ping raspberrypi.local` - the reply shows the IP.
2. Look at the connected-devices list on your hotspot / router admin page.
3. Plug a monitor and keyboard into the Pi and run `hostname -I`.

Write the address down (example: `192.168.43.57`). This is `<PI_IP>` below. The ESP32 `config.json` files need it.

---

## 3. Log in over SSH
In PowerShell on your laptop:
```
ssh pi@<PI_IP>
```
- Type `yes` to the fingerprint question the first time, then your password. Nothing shows while typing the password - that is normal.
- You are in when the prompt looks like `pi@raspberrypi:~ $`.

If `ssh` is not found, enable "OpenSSH Client" in Windows Settings -> Optional features.

---

## 4. Install Flask (the only dependency)
On the Pi:
```
sudo apt update
sudo apt install -y python3-flask
python3 -c "import flask; print('flask ok')"
```
**Check:** it prints `flask ok`.

Use `apt`, not `pip install flask`: on the October 2025 OS, system-wide `pip install` is blocked ("externally-managed-environment").

---

## 5. Copy the two files to the Pi
First create the folder, in PowerShell **on your laptop**:
```
ssh pi@<PI_IP> mkdir -p hsda
scp E:\PROJECT\hsda2\pi\relay_server.py E:\PROJECT\hsda2\pi\dashboard.html pi@<PI_IP>:~/hsda/
```
Then on the Pi confirm exactly two files are there:
```
ls -la ~/hsda
```
**Check:** only `relay_server.py` and `dashboard.html` (plus `__pycache__` later - that is ignored by the audit).

---

## 6. Run the relay
On the Pi:
```
cd ~/hsda
python3 relay_server.py
```
Expected output:
```
======================================================================
  HSDA RELAY - ZERO-KEY FILESYSTEM AUDIT
  dir     : /home/pi/hsda
  files   : ['dashboard.html', 'relay_server.py']
  flagged : 0 [] (0 = no key material on this node)
======================================================================
 * Running on all addresses (0.0.0.0)
 * Running on http://<PI_IP>:5000
[BENCH] Paillier-2048 encrypt (modexp) ... ms | Paillier add ... us | HSDA add ... us
```
The `[BENCH]` line appears after a few seconds. It is a one-time measurement on the Pi's own CPU that fills the performance table.

**Check from your laptop:**
- Browser: `http://<PI_IP>:5000` shows the dashboard with the green `ZERO-KEY AUDIT: 0 key files on Pi` badge.
- Or PowerShell: `Invoke-RestMethod http://<PI_IP>:5000/api/health` returns `ok : True`.

Leave this terminal open. `Ctrl+C` stops the relay. Its messages live in memory only, so a restart clears the pool.

---

## 7. Keep the IP address from changing (important)
The ESP32 boards have the Pi's IP written in `config.json`. If the Pi gets a new IP (phone hotspots do this often), the boards cannot find it.

Pick one:
- **Best - reservation on the hotspot/router:** bind the Pi's MAC address to a fixed IP in the router's DHCP settings. Phone hotspots usually cannot do this.
- **Static IP on the Pi (NetworkManager, the default on this OS):**
  ```
  nmcli -t -f NAME,DEVICE connection show --active      # note the connection name, e.g. "preconfigured"
  ip route | grep default                              # note the gateway, e.g. 192.168.43.1
  sudo nmcli connection modify "<NAME>" ipv4.method manual \
       ipv4.addresses <PI_IP>/24 ipv4.gateway <GATEWAY> ipv4.dns "<GATEWAY> 8.8.8.8"
  sudo nmcli connection up "<NAME>"
  ```
  Pick an address **outside** the hotspot's DHCP pool if you can. If you lose SSH after this, reconnect with the new address or use a monitor and keyboard to undo.
- **Do nothing:** before every demo run `hostname -I` on the Pi, and if the IP changed edit `config_A.json` / `config_B.json` and run `push_board.bat` again for each board.

> `raspberrypi.local` does **not** work as the `pi` value in the ESP32 config; use the numeric IP.

---

## 8. Start the relay automatically at boot (optional, recommended)
On the Pi:
```
sudo nano /etc/systemd/system/hsda-relay.service
```
Paste (change `pi` if your username differs):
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
Save (`Ctrl+O`, Enter, `Ctrl+X`), then:
```
sudo systemctl daemon-reload
sudo systemctl enable --now hsda-relay
systemctl status hsda-relay          # should say "active (running)"
journalctl -u hsda-relay -f          # live log; Ctrl+C to leave
```
Stop the manual `python3 relay_server.py` first, otherwise port 5000 is busy. The service file lives in `/etc/systemd/...`, not in `~/hsda`, so the audit stays at 0.

Useful: `sudo systemctl restart hsda-relay` (clears the pool), `sudo systemctl stop hsda-relay`.

---

## 9. Updating the relay later
Copy the new files again with the `scp` command from step 5, then `sudo systemctl restart hsda-relay` (or restart the manual run).

---

## 10. The zero-key audit - what it checks
The badge counts files inside `~/hsda` whose name ends in `.json`, `.pem`, `.key`, `.pfx` or contains the word "key". Keep the folder to the two files and the badge stays at **0**. If it shows a number, hover the badge to see the file list, delete the file on the Pi, and refresh.

---

## 11. Troubleshooting
| Symptom | Cause / fix |
|---|---|
| `ssh` times out | Wrong IP, Pi not on the network yet, or laptop on a different network. Re-check step 2. |
| `ping raspberrypi.local` fails | mDNS blocked. Use the IP from the router list or a monitor and `hostname -I`. |
| `scp: Permission denied` | Wrong username/password, or SSH was not enabled in Imager. |
| `ModuleNotFoundError: flask` | Run `sudo apt install -y python3-flask` (step 4). |
| `Address already in use` (port 5000) | The service or an old run is still active: `sudo systemctl stop hsda-relay` or `ss -ltnp \| grep 5000`, then stop that process. |
| Dashboard does not open from the laptop | Different network, wrong IP, or the hotspot isolates clients ("AP/client isolation" - turn it off). |
| Token dots stay grey on the dashboard | The ESP32s cannot reach the Pi: wrong `pi` IP in `config.json`, or they are on a different Wi-Fi. |
| Badge shows red / a number above 0 | A key or `.json` file is in `~/hsda`. Remove it (step 10). |
| Paillier numbers say "waiting..." | The one-time benchmark has not finished yet; wait a few seconds. |

---

## 12. Security note
The relay has no login and speaks plain HTTP. That is acceptable for a demo on your own private hotspot, and it is deliberate that it holds no keys - but do not expose port 5000 to the internet.
