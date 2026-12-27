#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Issue a bearer token for the pqc-posture-mcp servers and record only its SHA-512 hash.

Run this on a trusted machine (the server host's shell), never inside an AI chat.
The token is written to a 0600 file; the tokens file gets the hash.

    python3 scripts/gen_token.py --client-id ai-gateway \
        --scopes pqc:read,pqc:write --days 90 \
        --tokens-file secrets/pqc-tokens.json \
        --out ~/pqc-gateway.token

Then: put the token in your secrets manager, give it to the client, and delete
the --out file (shred -u). The server reloads the tokens file on change.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--client-id", required=True)
    ap.add_argument("--scopes", required=True,
                    help="comma list, e.g. pqc:read,pqc:write or pqc:read,pqc:ack_backslide or skills:read")
    ap.add_argument("--days", type=int, default=90, help="expiry in days (default 90)")
    ap.add_argument("--tokens-file", required=True, help="JSON tokens file to create or update")
    ap.add_argument("--out", help="write the token here (mode 0600)")
    ap.add_argument("--print", dest="do_print", action="store_true",
                    help="print the token to the terminal instead of --out (only on an interactive TTY)")
    ap.add_argument("--replace", action="store_true", help="drop existing entries for this client id (rotation)")
    a = ap.parse_args()

    if not a.out and not a.do_print:
        ap.error("give --out FILE (recommended) or --print")
    if a.do_print and not sys.stdout.isatty():
        ap.error("--print refuses to write a token into a pipe or log; use --out")

    token = secrets.token_urlsafe(48)  # 64 characters, 384 bits of entropy
    digest = hashlib.sha512(token.encode("utf-8")).hexdigest()
    expires = (dt.date.today() + dt.timedelta(days=a.days)).isoformat()
    scopes = [s.strip() for s in a.scopes.split(",") if s.strip()]

    path = Path(a.tokens_file)
    data = json.loads(path.read_text()) if path.exists() else {"tokens": []}
    if a.replace:
        data["tokens"] = [t for t in data["tokens"] if t.get("client_id") != a.client_id]
    data["tokens"].append({"client_id": a.client_id, "sha512": digest, "scopes": scopes, "expires": expires})
    path.parent.mkdir(parents=True, exist_ok=True)
    out = Path(a.out) if a.out else None
    if out and out.resolve() == path.resolve():
        ap.error("--out and --tokens-file must be distinct")
    # Stage the hash registry privately. Deployment assigns the service group.
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tokens-")
    created = False
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=2)
        if out:
            # Never follow a link or reuse another file's permissions.
            token_fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(token_fd, "w") as fh:
                fh.write(token + "\n")
        os.replace(tmp, path)
    except OSError as exc:
        if created and out:
            out.unlink(missing_ok=True)
        ap.error(f"could not issue token: {exc}")
    finally:
        Path(tmp).unlink(missing_ok=True)

    if out:
        print(f"token written to {out} (0600 on POSIX). Store it in your secrets manager, then: shred -u {out}")
    else:
        print(token)
    print(f"hash recorded for {a.client_id} in {path}: sha512 {digest[:16]}... scopes {scopes} expires {expires}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
