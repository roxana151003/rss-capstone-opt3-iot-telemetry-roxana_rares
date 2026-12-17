#!/usr/bin/env python3
"""Test vectors for the signed gateway: 2 valid messages accepted, 5 bad ones rejected."""
import copy
import time
from iot_gateway_auth import load_keys, tag_for, verify

KEYS = load_keys('device_keys.json')
WINDOW = 30.0

def signed(device, seq, temp, sent_at):
    # build a valid, correctly signed message
    m = {'device':device, 'seq':seq, 'temp_c':temp, 'sent_at':sent_at}
    m['tag'] = tag_for(KEYS[device], m)
    return m

def run():
    now = time.time()
    seen = {}            # shared across cases, like one running gateway
    rows = []
    def check(name, msg, exp_ok, exp_reason):
        ok, reason = verify(KEYS, seen, msg, now, WINDOW)
        rows.append((ok == exp_ok and reason == exp_reason, name, ok, reason, exp_ok, exp_reason))

    # valid messages from two sensors
    check('valid sensor-A', signed('sensor-A', 1, 23.0, now), True, 'ok')
    check('valid sensor-B', signed('sensor-B', 1, 24.5, now), True, 'ok')
    # reading changed after signing -> tag no longer matches
    t = signed('sensor-A', 2, 23.0, now); t['temp_c'] = 85.0
    check('changed reading', t, False, 'bad tag')
    # signed with the wrong device's key
    w = {'device':'sensor-A', 'seq':3, 'temp_c':23.0, 'sent_at':now}
    w['tag'] = tag_for(KEYS['sensor-B'], w)
    check('wrong key', w, False, 'bad tag')
    # no tag at all
    check('missing tag', {'device':'sensor-A', 'seq':4, 'temp_c':23.0, 'sent_at':now}, False, 'missing tag')
    # same message sent twice -> second is a replay
    r = signed('sensor-A', 10, 23.0, now)
    check('first message', copy.deepcopy(r), True, 'ok')
    check('replayed message', copy.deepcopy(r), False, 'replay or old seq')
    # timestamp older than the window
    check('old timestamp', signed('sensor-B', 2, 24.5, now - (WINDOW + 90)), False, 'stale timestamp')

    width = max(len(x[1]) for x in rows)
    all_pass = True
    for passed, name, ok, reason, eok, ereason in rows:
        all_pass = all_pass and passed
        flag = 'PASS' if passed else 'FAIL'
        print(f"{name.ljust(width)}  {flag}  got(accepted={ok}, {reason})  expected(accepted={eok}, {ereason})")
    print()
    print('ALL PASS' if all_pass else 'SOME FAILED')
    return 0 if all_pass else 1

if __name__ == '__main__':
    raise SystemExit(run())
