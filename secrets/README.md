# secrets/ (server host only; never commit, never paste into a chat)

- `pqc-tokens.json` and `skills-tokens.json` hold SHA-512 **hashes** of bearer tokens, made by
  `scripts/gen_token.py`. They hold no token values, but keep them `root:10001 0640`.
- The tokens themselves live in your secrets manager and in each client's config.
