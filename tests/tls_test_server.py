# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Test TLS 1.3 server with configurable groups. Needs Python 3.15+ linked to OpenSSL 3.5+.

Usage: python3.15 tls_test_server.py PORT GROUPS CERT KEY
Example: python3.15 tls_test_server.py 18443 MLKEM1024:SecP384r1MLKEM1024 cert.pem key.pem
(conftest.py generates a throwaway cert/key per run)
"""
import socket
import ssl
import sys
import threading


def main():
    port, groups = int(sys.argv[1]), sys.argv[2]
    cert, key = sys.argv[3], sys.argv[4]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups(groups)
    ctx.load_cert_chain(cert, key)
    srv = socket.create_server(("127.0.0.1", port))
    print(f"ready {port} {groups} {ssl.OPENSSL_VERSION}", flush=True)
    def handle(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as s:
                s.recv(1)
        except Exception:  # noqa: BLE001, S110  (a test server ignores client hang-ups)
            pass
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
