# main.py - HSDA bidirectional token (MicroPython). Same file on BOTH ESP32 boards.
# Files on each board:  main.py  hsda_lib.py  keys.json (keys_A/keys_B)  config.json
# config.json example:
#   {"ssid":"MyHotspot","password":"secret","pi":"10.69.21.58","port":5000,
#    "led_kind":"gpio","led_pin":2}          <- classic ESP32 (onboard LED, GPIO 2)
#   {"ssid":"MyHotspot","password":"secret","pi":"10.69.21.58","port":5000,
#    "led_kind":"neopixel","led_pin":48}     <- ESP32-S3 (RGB LED, GPIO 48)
import json
import select
import socket
import sys
import time

import network

import hsda_lib

with open("config.json") as f:
    CFG = json.load(f)
with open("keys.json") as f:
    KEYS = json.load(f)

# ------------------------------------------------------------------ LED
COLORS = {"off": (0, 0, 0), "ok": (0, 40, 0), "err": (60, 0, 0), "tx": (0, 0, 40)}
_led = None
if CFG.get("led_kind") == "neopixel":
    import neopixel
    from machine import Pin
    _led = neopixel.NeoPixel(Pin(CFG.get("led_pin", 48)), 1)
elif CFG.get("led_kind") == "gpio":
    from machine import Pin
    _led = Pin(CFG.get("led_pin", 2), Pin.OUT)


def led(state):
    if _led is None:
        return
    if CFG.get("led_kind") == "neopixel":
        _led[0] = COLORS.get(state, (0, 0, 0))
        _led.write()
    else:
        _led.value(0 if state == "off" else 1)


# ------------------------------------------------------------------ Wi-Fi
wlan = network.WLAN(network.STA_IF)


def connect_wifi():
    wlan.active(True)
    if wlan.isconnected():
        return True
    wlan.connect(CFG["ssid"], CFG["password"])
    t0 = time.ticks_ms()
    while not wlan.isconnected() and time.ticks_diff(time.ticks_ms(), t0) < 15000:
        led("tx")
        time.sleep_ms(250)
        led("off")
        time.sleep_ms(250)
    return wlan.isconnected()


def status():
    ok = wlan.isconnected()
    return {"wifi": ok, "ip": wlan.ifconfig()[0] if ok else ""}


# ------------------------------------------------------------------ tiny HTTP/1.0 JSON client
def http(method, path, body):
    addr = socket.getaddrinfo(CFG["pi"], CFG.get("port", 5000))[0][-1]
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect(addr)
        data = json.dumps(body) if body is not None else ""
        req = "%s %s HTTP/1.0\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (
            method, path, CFG["pi"], len(data), data)
        s.sendall(req.encode())
        buf = b""
        while True:
            d = s.recv(512)
            if not d:
                break
            buf += d
    finally:
        s.close()
    head, _, payload = buf.partition(b"\r\n\r\n")
    code = int(head.split(b" ")[1])
    return code, (json.loads(payload) if payload else None)


def emit(line):
    sys.stdout.write(line + "\n")


# ------------------------------------------------------------------ main loop
connect_wifi()
dev = hsda_lib.Device(KEYS, CFG, http, emit, led, status)
dev.hello()
poller = select.poll()
poller.register(sys.stdin, select.POLLIN)
last_hello = time.ticks_ms()

while True:
    if not wlan.isconnected() and time.ticks_diff(time.ticks_ms(), last_hello) > 20000:
        connect_wifi()
        last_hello = time.ticks_ms()
    while poller.poll(0):
        dev.handle_line(sys.stdin.readline())
    dev.tick()
    time.sleep_ms(15)
