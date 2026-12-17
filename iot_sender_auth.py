#!/usr/bin/env python3
"""Sends bounded classroom UDP sensor readings inside the 10.0.0.0/24 lab. Signed copy."""
import argparse
import hashlib
import hmac
import json
import socket
import time
from pathlib import Path

def main():
    p = argparse.ArgumentParser(description='Simulated IoT sensor traffic')
    p.add_argument('--device', required=True)
    p.add_argument('--target', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--count', type=int, default=5)
    p.add_argument('--interval', type=float, default=0.4)
    p.add_argument('--temp', type=float, default=23.0)
    p.add_argument('--keys', default='device_keys.json')
    p.add_argument('--state', default='')
    a = p.parse_args()
    if a.target not in ('10.0.0.2', '127.0.0.1'):
        p.error('only the lab gateway 10.0.0.2 (or local test 127.0.0.1) is allowed')
    if not 1 <= a.count <= 100 or not 0.01 <= a.interval <= 5:
        p.error('count must be 1..100 and interval 0.01..5 seconds')
    if not (0 < a.port < 65536):
        p.error('invalid UDP port')
    device = a.device[:40]
    # load this device's secret key (one key per device)
    with open(a.keys, encoding='utf-8') as f:
        keys = json.load(f)
    if device not in keys:
        p.error(f'no key for device {device!r} in {a.keys}')
    key = bytes.fromhex(keys[device])
    # continue the seq from the state file so a restart does not reuse numbers
    start = 1
    if a.state:
        try:
            start = int(Path(a.state).read_text()) + 1
        except (FileNotFoundError, ValueError):
            start = 1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for seq in range(start, start + a.count):
            obj = {'device': device, 'seq':seq,
                   'temp_c':a.temp, 'sent_at':round(time.time(),3)}
            # sign the same fields, in the same order, the gateway will check
            text = f"{obj['device']}|{obj['seq']}|{obj['sent_at']}|{obj['temp_c']}"
            obj['tag'] = hmac.new(key, text.encode('utf-8'), hashlib.sha256).hexdigest()
            sock.sendto(json.dumps(obj).encode('utf-8'), (a.target,a.port))
            if a.state:
                Path(a.state).write_text(str(seq))
            time.sleep(a.interval)
    print(f'SENT {a.count} signed UDP telemetry packets from {a.device} to {a.target}:{a.port}', flush=True)

if __name__ == '__main__':
    main()
