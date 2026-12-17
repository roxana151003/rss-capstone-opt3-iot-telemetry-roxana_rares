#!/usr/bin/env python3
"""Measures the HMAC overhead: message size, and sign/verify time per message."""
import json
import time
from iot_gateway_auth import load_keys, tag_for, verify

KEYS = load_keys('device_keys.json')
DEVICE = 'sensor-A'
KEY = KEYS[DEVICE]
N = 200000

def main():
    base = {'device':DEVICE, 'seq':1, 'temp_c':23.0, 'sent_at':round(time.time(),3)}
    plain = len(json.dumps(base).encode('utf-8'))
    signed = dict(base); signed['tag'] = tag_for(KEY, base)
    signed_len = len(json.dumps(signed).encode('utf-8'))

    # time to sign one message at the sensor
    t0 = time.perf_counter()
    for _ in range(N):
        tag_for(KEY, base)
    sign_us = (time.perf_counter() - t0) / N * 1e6

    # time to verify one message at the gateway (fresh seen, fresh timestamp)
    now = time.time()
    msg = dict(base); msg['sent_at'] = now; msg['tag'] = tag_for(KEY, msg)
    t0 = time.perf_counter()
    for _ in range(N):
        verify(KEYS, {}, msg, now, 30.0)
    verify_us = (time.perf_counter() - t0) / N * 1e6

    print('message size without tag:', plain, 'bytes')
    print('message size with tag   :', signed_len, 'bytes')
    print('added by the tag        :', signed_len - plain, 'bytes')
    print(f'sign time per message   : {sign_us:.2f} us')
    print(f'verify time per message : {verify_us:.2f} us')
    print(f'(averaged over {N} runs)')

if __name__ == '__main__':
    main()
