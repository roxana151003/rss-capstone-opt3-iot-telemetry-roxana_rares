#!/usr/bin/env python3
"""Measures what TLS costs for the same reading, to compare with the HMAC tag.

Offline: client and server run in one process over memory buffers, so no
topology is needed. Certificate verification stays ON, as in Session 4.
Run as root (the Session 4 key is readable only by root):
    sudo python3 tls_cost.py | tee tls_cost_output.txt
"""
import argparse
import json
import ssl
import time

STATE = '/opt/rss-session4/state'
N = 200000


def connect(cert, key, version, ip):
    """Do a full handshake in memory; return both ends and the bytes each way."""
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    client_ctx = ssl.create_default_context(cafile=cert)
    client_ctx.minimum_version = client_ctx.maximum_version = version
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=ip)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    up = down = 0
    finished = set()
    while len(finished) < 2:
        for name, end in (('client', client), ('server', server)):
            if name not in finished:
                try:
                    end.do_handshake()
                    finished.add(name)
                except ssl.SSLWantReadError:
                    pass
            data = c_out.read()
            up += len(data)
            s_in.write(data)
            data = s_out.read()
            down += len(data)
            c_in.write(data)
    return client, server, c_out, s_in, up, down


def main():
    p = argparse.ArgumentParser(description='TLS cost for one sensor reading')
    p.add_argument('--cert', default=f'{STATE}/server.crt')
    p.add_argument('--key', default=f'{STATE}/server.key')
    p.add_argument('--ip', default='10.0.0.2')
    a = p.parse_args()
    # the same unsigned message that bench.py measures
    msg = json.dumps({'device': 'sensor-A', 'seq': 1, 'temp_c': 23.0,
                      'sent_at': round(time.time(), 3)}).encode('utf-8')
    print('OpenSSL:', ssl.OPENSSL_VERSION)
    print('message size without protection:', len(msg), 'bytes')
    for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
        client, server, c_out, s_in, up, down = connect(a.cert, a.key, version, a.ip)
        client.write(msg)
        record = c_out.read()
        s_in.write(record)
        assert server.read(4096) == msg
        # time the server side only: decrypt and check one record
        spent = 0.0
        for _ in range(N):
            client.write(msg)
            s_in.write(c_out.read())
            t0 = time.perf_counter()
            server.read(4096)
            spent += time.perf_counter() - t0
        print()
        print(client.version(), client.cipher()[0])
        print('  handshake, client to server :', up, 'bytes')
        print('  handshake, server to client :', down, 'bytes')
        print('  one reading as a TLS record :', len(record), 'bytes')
        print('  added per reading           :', len(record) - len(msg), 'bytes')
        print(f'  decrypt + check per reading : {spent / N * 1e6:.2f} us')
    print()
    print(f'(times averaged over {N} readings; TCP/IP headers not included)')


if __name__ == '__main__':
    main()
