# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
import hashlib

digest = hashlib.sha512(b"payload").hexdigest()
