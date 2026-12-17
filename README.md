# Option 3 - Authenticated IoT telemetry

Authors: Nitu Rares-Mihai, Zaharia Roxana-Florina
GitHub: https://github.com/roxana151003/rss-capstone-opt3-iot-telemetry-roxana_rares

Ubuntu 22.04.5, Python 3.10.12, Mininet-WiFi 2.7, OpenSSL 3.0.2.
The gateway accepts a reading only if its HMAC tag is valid, its timestamp is recent and it is not a replay.
We worked as a pair, so we also completed a stretch goal: HMAC compared with TLS.

## Contributions
- Zaharia Roxana-Florina (testing and analysis): attack tests and rejected cases, replay and reboot tests, test vectors, overhead benchmark, latency analysis, HMAC compared with TLS
- Nitu Rares-Mihai (implementation and security): topology setup, analysis of the original gateway, HMAC in the sender and gateway, per-device keys, replay protection, state file for the sequence number

## Files
Scripts:
- iot_sender_auth.py - sender, signs each message
- iot_gateway_auth.py - gateway, checks tag, timestamp and sequence number
- make_keys.py - generates one key per device
- device_keys.json - the lab keys of sensor-A and sensor-B, used only in this lab. This file is not in the
  GitHub copy; make a new one with: python3 make_keys.py sensor-A sensor-B > device_keys.json
- test_vectors.py - 3 valid and 5 bad messages
- bench.py - message size, sign and verify time
- iot_gateway_baseline.py - original gateway plus sent_at in the log, for the latency without authentication
- tls_cost.py - cost of TLS for the same reading (stretch goal)
- originals/ - unmodified Session 3 scripts
- diff_sender.patch, diff_gateway.patch - our changes against the originals

Results:
- test_vectors_output.txt - 8 of 8 PASS
- benchmark_output.txt - the overhead run used in the report
- iot-gateway-auth.jsonl - gateway log with every accepted and rejected message (23 messages)
- iot-gateway-baseline.jsonl - log of the run without authentication (10 messages)
- tls_cost_output.txt - the TLS measurement used in the report
- second_vm_run/ - the same tests on a second VM: gateway log, test vectors and benchmark

## Second run on a different VM
We ran the same tests again on a second VM, on a different computer. The gateway made the same decisions on both.

| | First VM | Second VM |
|---|---|---|
| System | Ubuntu 22.04.5, Python 3.10 | Ubuntu 24.04.4, Python 3.12 |
| Live run | 16 accepted, 7 rejected | 16 accepted, 7 rejected |
| Test vectors | 8 of 8 PASS | 8 of 8 PASS |
| Signing / verification time | 6.68 / 7.96 us | 2.50 / 3.56 us |
| Latency: min / median / max | 3.0 / 5.5 / 12.0 ms | 5.0 / 17.5 / 33.0 ms |

The other numbers in this file are from the first VM.

## Run order
Run steps 1, 5, 6 and 7 from this folder. iot_sender.py, iot_gateway.py and topology.py
are the Session 3 files, already in /opt/sdwn-lab.

### 1. Copy the scripts and make the two attack key files
    sudo cp iot_sender_auth.py iot_gateway_auth.py iot_gateway_baseline.py device_keys.json /opt/sdwn-lab/scripts/
    python3 make_keys.py sensor-A > /tmp/wrong_keys.json
    python3 make_keys.py sensor-X > /tmp/unknown_keys.json

Only for a repeated run: delete the old state files, so that the sequence starts at 1 again,
and move the old log away, because the gateway adds lines to it:

    sudo rm -f /tmp/senderA.state /tmp/senderB.state
    sudo mv /opt/sdwn-lab/state/iot-gateway-auth.jsonl /opt/sdwn-lab/state/iot-gateway-auth.old.jsonl

### 2. Start the network
Terminal A:

    cd /opt/pox
    python3 pox.py openflow.of_01 --address=127.0.0.1 --port=6633 sdwn_learning

Terminal B:

    cd /opt/sdwn-lab/scripts
    sudo python3 /opt/sdwn-lab/topology.py

### 3. Live run (Tasks 1, 2 and 5), at the mininet-wifi> prompt
The original gateway accepts an unsigned message, then we stop it:

    sta2 sh -c 'python3 -u iot_gateway.py --bind 10.0.0.2 > /tmp/gw_orig.out 2>&1 &'
    sta1 python3 iot_sender.py --device sensor-A --count 2 --temp 22
    sta2 cat /tmp/gw_orig.out
    sta2 pkill -f 'iot_gateway.py'

The signed gateway:

    sta2 sh -c 'python3 -u iot_gateway_auth.py --bind 10.0.0.2 > /tmp/gw_auth.out 2>&1 &'
    sta2 ss -lunp | grep 56830
    sta1 python3 iot_sender.py --device sensor-A --count 2 --temp 22
    sta1 python3 iot_sender_auth.py --device sensor-A --count 5 --temp 22 --state /tmp/senderA.state
    sta3 python3 iot_sender_auth.py --device sensor-B --count 5 --temp 24 --state /tmp/senderB.state
    sta1 python3 iot_sender.py --device sensor-A --count 1 --temp 22
    sta1 python3 iot_sender_auth.py --device sensor-A --count 1 --temp 22 --keys /tmp/wrong_keys.json
    sta1 python3 iot_sender_auth.py --device sensor-X --count 1 --temp 22 --keys /tmp/unknown_keys.json
    sta1 python3 iot_sender_auth.py --device sensor-A --count 2 --temp 22
    sta1 python3 iot_sender_auth.py --device sensor-A --count 3 --temp 22 --state /tmp/senderA.state
    sta1 python3 iot_sender_auth.py --device sensor-A --count 3 --temp 22 --state /tmp/senderA.state

Expected in /opt/sdwn-lab/state/iot-gateway-auth.jsonl, 23 messages:

| Messages | Result |
|---|---|
| sensor-A and sensor-B signed | 10 accepted |
| sensor-A unsigned (original sender) | 3 rejected: missing tag |
| sensor-A with a wrong key | 1 rejected: bad tag |
| sensor-X, not enrolled | 1 rejected: unknown device |
| sensor-A restarted without the state file | 2 rejected: replay or old seq |
| sensor-A resumed with the state file (seq 6-11) | 6 accepted |

Latency of the 16 accepted messages in our log: min 3.0, median 5.5, max 12.0 ms.

### 4. Latency without authentication (separate run, same topology)
    sta2 pkill -f 'iot_gateway_auth.py'
    sta2 sh -c 'python3 -u iot_gateway_baseline.py --bind 10.0.0.2 > /tmp/gw_baseline.out 2>&1 &'
    sta1 python3 iot_sender.py --device sensor-A --count 5 --temp 22
    sta3 python3 iot_sender.py --device sensor-B --count 5 --temp 24

| 10 messages each | No auth | With auth |
|---|---|---|
| minimum | 4.0 ms | 3.0 ms |
| median | 7.5 ms | 6.0 ms |
| mean | 11.8 ms | 7.0 ms |
| maximum | 34.0 ms | 12.0 ms |

We made this run after the demo video. The two runs are similar: checking the tag takes a few microseconds, while the network delay changes by several milliseconds.

### 5. Test vectors (Task 3), no topology needed
    python3 test_vectors.py

Expected: ALL PASS. Saved in test_vectors_output.txt.

### 6. Overhead (Task 4), no topology needed
    python3 bench.py

Our saved run (benchmark_output.txt): 75 bytes without the tag, 150 with it, 6.68 us to sign, 7.96 us to verify.
The demo video shows an earlier run, with 4.72 us and 7.61 us. The times change a little at every run.

### 7. Stretch goal: cost of TLS for the same reading, no topology needed
    mkdir -p ~/tls_cert
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
      -keyout ~/tls_cert/server.key -out ~/tls_cert/server.crt \
      -subj "/C=RO/O=RSS Lab/CN=rss-s4-lab-server" -addext "subjectAltName=IP:10.0.0.2,DNS:rss-s4-lab-server"
    python3 tls_cost.py --cert ~/tls_cert/server.crt --key ~/tls_cert/server.key

Our saved run (tls_cost_output.txt): TLS 1.3 adds 22 bytes per reading, after a 2266-byte handshake.
The comparison is in Table 5 of the report.

### 8. Clean-up
At mininet-wifi>, then Ctrl+C in Terminal A:

    exit

Then, in Terminal B:

    sudo mn -c
    sudo rm -f /tmp/senderA.state /tmp/senderB.state /tmp/gw_auth.out /tmp/gw_orig.out /tmp/gw_baseline.out /tmp/wrong_keys.json /tmp/unknown_keys.json
