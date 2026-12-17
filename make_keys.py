#!/usr/bin/env python3
"""Generate a per-device key file. Usage: python3 make_keys.py sensor-A sensor-B > device_keys.json"""
import json
import os
import sys


def main():
    devices = sys.argv[1:] or ["sensor-A", "sensor-B"]
    keys = {dev: os.urandom(32).hex() for dev in devices}
    print(json.dumps(keys, indent=2))


if __name__ == "__main__":
    main()
