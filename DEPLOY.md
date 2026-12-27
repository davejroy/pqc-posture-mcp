# Deploy over HTTP (Docker Compose + Traefik)

Use this when several clients (an AI gateway, agents, teammates) should share one copy of the servers. For a single desktop client, stdio is simpler: see `deploy/clients/CLIENTS.md`.

Rules that make this safe:

- Internal only. Do not publish these endpoints to the internet or through a public tunnel.
- One change at a time, with a verify and a rollback.
- Tokens are created and stored on the server host and in your secrets manager, never in a chat.

## 1. Get the code and check it

```bash
git clone https://github.com/<owner>/pqc-posture-mcp /opt/pqc-mcp && cd /opt/pqc-mcp
sha512sum -c --quiet MANIFEST.sha512 && echo ALL-OK
```

## 2. Configure (no secrets)

```bash
cp .env.example .env
nano .env        # PROXY_NETWORK, PROXY_ENTRYPOINT, POSTURE_HOSTNAME, SKILLS_HOSTNAME
docker network ls   # PROXY_NETWORK must match your reverse proxy's network
```

## 3. Tokens (on the server host)

```bash
python3 scripts/gen_token.py --client-id ai-gateway --scopes pqc:read,pqc:write --days 90 \
  --tokens-file secrets/pqc-tokens.json --out ~/pqc-gateway.token
python3 scripts/gen_token.py --client-id ai-gateway --scopes skills:read --days 90 \
  --tokens-file secrets/skills-tokens.json --out ~/skills-gateway.token
sudo chown root:10001 secrets/*.json && sudo chmod 0640 secrets/*.json
```

Use a private directory and a new, unused output filename for each rotation. The generator refuses existing output files and symlinks. On POSIX the replacement hash registry starts owner-only. Repeat the service group and mode step above after every rotation before reloading the service. On Windows restrict the directory ACL before use.

Store both token values in your secrets manager, test that they come back, then `shred -u ~/pqc-gateway.token ~/skills-gateway.token`. The JSON files hold only SHA-512 hashes.

## 4. Reverse proxy

Copy `deploy/traefik/pqc-mcp.yml` into Traefik's file-provider directory. Edit `sourceRange` to your internal ranges. If you already have `m2m` TLS options, delete the `tls:` block first.

## 5. Build and start

```bash
docker compose up -d --build
docker compose ps                          # both services healthy
docker compose logs --tail 20 pqc-skills-mcp   # no manifest warnings
```

## 6. Internal DNS

Point `POSTURE_HOSTNAME` and `SKILLS_HOSTNAME` at the reverse proxy in your internal resolver only.

## 7. Verify

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://pqc-posture.example.internal/mcp     # expect 401 without a token
openssl s_client -connect <proxy-ip>:443 -servername pqc-posture.example.internal \
  -tls1_3 -groups SecP384r1MLKEM1024 -brief </dev/null 2>&1 | grep -E "Protocol|group"   # OpenSSL 3.5+
```

Then from a connected client: "pqc_probe_network protocol=tls on the proxy address, port 443, sni pqc-posture.example.internal". Expect H1024, which is Traefik's ceiling today.

## 8. Rollback

```bash
docker compose down
```

Remove the Traefik file and the DNS records, and delete the token entries from both JSON files. The CBOM stays in the `pqc-data` volume until you remove it.

## 9. Operate

- Rotate tokens every 90 days: re-run step 3 with `--replace`. The servers reload the tokens files on change.
- After changing skills or docs: `python3 scripts/make_manifest.py src/pqc_skills_mcp/content`, sign the manifest, rebuild.
- After editing `standards.py`: `PYTHONPATH=src python3 scripts/gen_docs.py`, then regenerate the manifest.
- Back up the `pqc-data` volume (CBOM and probe history).

About 30 minutes, internal only, and every step has a check and a way back.
