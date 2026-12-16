# CI-only OSS-Fuzz / ClusterFuzzLite builder image (never deployed as a runtime container;
# OSS-Fuzz build_fuzzers executes compile_python_fuzzer as root to write artifacts into /out).
# trivy:ignore:AVD-DS-0002
# trivy:ignore:DS-0002
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:082662bb4b0e1e1335bf1856ee2cfeee2198b1bf6f9314b534495f535f354726
COPY src pyproject.toml uv.lock .clusterfuzzlite $SRC/pqc-posture-mcp/
WORKDIR $SRC/pqc-posture-mcp
COPY .clusterfuzzlite/build.sh $SRC/
