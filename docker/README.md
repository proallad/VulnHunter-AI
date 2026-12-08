# Docker setup and CI verification

This is a local/CI configuration, not a public production deployment. Only the
frontend port is published, bound to loopback. The frontend proxies /api/ and
/health to FastAPI. Local development source URLs are rewritten only in the
image. A fresh SQLite database lives on the named `vulnhunter_data` volume;
the existing local database is not copied or modified.

## Prerequisites and startup

Docker Engine and Docker Compose v2 or newer. Copy `.env.docker.example` to
root `.env`, replace `JWT_SECRET` with a cryptographically random value, and
optionally set `VULNHUNTER_LLM_API_KEY` for live AI inference. Do not commit
`.env`. Generate a secret locally with `python -c "import secrets; print(secrets.token_hex(32))"`.

Stop any local static server already using port 5501, then from the project root:

```sh
docker compose up --build
```

Open http://127.0.0.1:5501. To stop containers without deleting data:
`docker compose down`. Do not use `down -v` for persistent local data.

## Automated verification

GitHub Actions uses an Ubuntu runner to build images, run existing backend
unit tests, start the stack, and exercise health, frontend delivery, authentication,
and synthetic no-inference agent paths. CI uses a disposable JWT secret and
database. The CI workflow does not require a real OpenRouter key and does not
test live LLM reliability, active scanners or browser rendering.

Direct Python dependencies are pinned to the reported development versions.
Base image tags and Linux-specific transitive dependencies are not digest/hash
locked; the CI build must confirm availability and compatibility. Local Windows
Docker Engine may be unavailable because Virtual Machine Platform reverts after
reboot; Linux CI is an alternative verification path, not proof of a local fix.

Do not expose the scanner publicly before authorization controls, secret handling,
tenant isolation, egress/SSRF protections and deployment security are reviewed.
