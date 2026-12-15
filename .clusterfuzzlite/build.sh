#!/bin/bash -eu
# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0

export PYTHONPATH="$SRC/pqc-posture-mcp/src:${PYTHONPATH:-}"
compile_python_fuzzer "$SRC/pqc-posture-mcp/.clusterfuzzlite/fuzz_parsers.py" \
  --hidden-import=pqc_posture_mcp.scope \
  --hidden-import=pqc_posture_mcp.fw_verify \
  --hidden-import=pqc_posture_mcp.untrusted \
  --hidden-import=pqc_posture_mcp.zt_graph \
  --hidden-import=pqc_posture_mcp.codescan \
  --hidden-import=pqc_posture_mcp.codescan_rules \
  --hidden-import=pqc_posture_mcp.codescan_ast \
  --hidden-import=pqc_posture_mcp.codescan_structured \
  --hidden-import=pqc_posture_mcp.codescan_docs
