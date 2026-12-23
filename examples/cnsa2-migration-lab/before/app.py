# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
digest = hashlib.md5(b"payload").hexdigest()
