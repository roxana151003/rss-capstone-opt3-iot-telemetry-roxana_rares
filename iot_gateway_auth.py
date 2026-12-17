#!/usr/bin/env python3
"""Isolated Wi-Fi IoT exercise: bounded UDP telemetry gateway. Signed copy with HMAC check."""
import argparse
import hashlib
import hmac
import json
import signal
import socket
import time
from pathlib import Path

RUNNING = True

def shutdown(_signal, _frame):
    global RUNNING
    RUNNING = False

def load_keys(path):
    # one secret key per device, stored as hex
    with open(path, encoding='utf-8') as f:
        return {dev: bytes.fromhex(k) for dev, k in json.load(f).items()}

def tag_for(key, msg):
    # same fields, same order the sender used
    text = f"{msg['device']}|{msg['seq']}|{msg['sent_at']}|{msg['temp_c']}"
    return hmac.new(key, text.encode('utf-8'), hashlib.sha256).hexdigest()

def verify(keys, seen, msg, now, window):
    # returns (accepted, reason); trust a field only after the tag checks out
    try:
        device = str(msg['device'])
        seq = int(msg['seq'])
        sent_at = float(msg['sent_at'])
        temp = float(msg['temp_c'])
    except (KeyError, TypeError, ValueError):
        return False, 'invalid telemetry'
    if not (-50 <= temp <= 150):
        return False, 'invalid telemetry'
    key = keys.get(device)
    if key is None:
        return False, 'unknown device'
    tag = msg.get('tag')
    if not isinstance(tag, str) or not tag:
        return False, 'missing tag'
    # constant-time compare so a wrong tag cannot be found by timing
    if not hmac.compare_digest(tag_for(key, msg), tag):
        return False, 'bad tag'
    # too old -> likely a replayed old capture
    if abs(now - sent_at) > window:
        return False, 'stale timestamp'
    # seq must keep increasing per device, so a repeat is dropped
    last = seen.get(device)
    if last is not None and seq <= last:
        return False, 'replay or old seq'
    seen[device] = seq
    return True, 'ok'

def main():
    p = argparse.ArgumentParser(description='Classroom UDP telemetry receiver')
    p.add_argument('--bind', default='10.0.0.2')
    p.add_argument('--port', type=int, default=56830)
    p.add_argument('--log', default='/opt/sdwn-lab/state/iot-gateway-auth.jsonl')
    p.add_argument('--keys', default='device_keys.json')
    p.add_argument('--window', type=float, default=30.0)
    a = p.parse_args()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    Path(a.log).parent.mkdir(parents=True, exist_ok=True)
    keys = load_keys(a.keys)
    seen = {}
    count = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, \
            open(a.log, 'a', encoding='utf-8', buffering=1) as log:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((a.bind, a.port))
        sock.settimeout(1.0)
        print(f'GATEWAY READY on {a.bind}:{a.port}', flush=True)
        while RUNNING:
            try:
                data, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            now = time.time()
            try:
                payload = json.loads(data.decode('utf-8'))
            except (UnicodeError, json.JSONDecodeError):
                payload = None
            if not isinstance(payload, dict):
                ok, reason = False, 'invalid telemetry'
                payload = {}
            else:
                ok, reason = verify(keys, seen, payload, now, a.window)
            record = {'ts':round(now, 3), 'src_ip':source[0],
                      'device':str(payload.get('device',''))[:40],
                      'seq':payload.get('seq'), 'temp_c':payload.get('temp_c'),
                      'sent_at':payload.get('sent_at'),
                      'accepted':ok, 'reason':reason}
            if ok:
                record['application_anomaly'] = bool(float(payload['temp_c']) >= 70)
            count += 1
            log.write(json.dumps(record, sort_keys=True)+'\n')
            # print every rejection, plus the first few lines, as before
            if not ok or count <= 6 or count % 20 == 0:
                print(json.dumps(record, sort_keys=True), flush=True)
    print('GATEWAY STOPPED', flush=True)

if __name__ == '__main__':
    main()
