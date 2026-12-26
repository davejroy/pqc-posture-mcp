# Reproducible builds

The Python wheel and sdist are reproducible: anyone who builds a tagged release from its source gets
the same files, bit for bit, as the ones published on GitHub and PyPI.

## How the build is made reproducible

- `release.yml` sets `SOURCE_DATE_EPOCH` to the commit time of the tagged commit
  (`git log -1 --format=%ct`) before `uv build`, so every timestamp inside the wheel and sdist is
  fixed.
- The build backend is pinned, with hashes, in `requirements/build-backend.txt`. CI and `release.yml`
  pass it to `uv build --build-constraints`, so every build uses the same Hatchling. Runtime
  dependencies are pinned in `uv.lock`.
- The `reproducible-build` job in `.github/workflows/ci.yml` runs on every pull request and every
  push to `main`. It builds twice, from two separate copies of the source, and fails unless the
  SHA-512 of every file matches.

The container images are not covered here. They are built with the same `SOURCE_DATE_EPOCH`, but
their base images and system packages can change between builds, so their digests are not expected
to match a rebuild.

## Rebuild a release yourself

You need git and [uv](https://docs.astral.sh/uv/) (the release workflow uses uv 0.14.0).

```bash
git clone https://github.com/davejroy/pqc-posture-mcp
cd pqc-posture-mcp
TAG=v2.1.0
mkdir -p /tmp/rebuild/src
git archive "$TAG" | tar -x -C /tmp/rebuild/src
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct "$TAG")"
(cd /tmp/rebuild/src && uv build --build-constraints requirements/build-backend.txt --out-dir /tmp/rebuild/dist)
(cd /tmp/rebuild/dist && sha512sum -- *)
```

Then compare the two lines with the `.whl` and `.tar.gz` lines of the release's `SHA512SUMS` asset.
`SHA512SUMS` is itself signed with Sigstore; [SECURITY.md](../SECURITY.md) shows how to verify it.

## Check on v2.1.0

On 2026-12-23, v2.1.0 was rebuilt this way from the tag and compared with the published release
assets. Both files matched the published SHA-512 values:

| File | SHA-512 (first 20 hex digits) |
|---|---|
| `pqc_posture_mcp-2.1.0-py3-none-any.whl` | `5b7a24a626015c0a0105` |
| `pqc_posture_mcp-2.1.0.tar.gz` | `5bc06c9ec21e31f6064d` |
