# Security and data-leak review (December 2026)

Scope: the whole `app/` tree, the dashboard JS, Docker/nginx files and the
git history. Tools: bandit, detect-secrets, a regex sweep of every commit for
key/token formats, pip-audit, plus a manual read of the auth, session,
permission, export, notification, enrichment and SSRF code.

No secrets were found in the code or in the history, and pip-audit reports
no known vulnerabilities in the pinned dependencies.

## Fixed

| # | Severity | Issue | Fix |
|---|----------|-------|-----|
| 1 | Medium | SSRF guard let `100.64.0.0/10` (carrier-grade NAT, Tailscale) through: `is_private` doesn't cover it. A user with `can_block` could make the server fetch from those hosts via an answer-IP source. | `url_safety` also refuses any address that isn't `is_global`. |
| 2 | Medium | Open redirect after sign-in: `/login?next=//evil.example` (login page) and `/api/sso/login?next=/\evil.example` (browsers read `\` as `/`). | One check on both sides: only `/path`, no `//`, no `\`, no control characters. |
| 3 | Medium | Data leak between users: `/api/stats`, `/api/query-log` and `/api/query-log/clients` returned the names of **every** device on the network to a user limited to a few clients. | Names are filtered to the user's clients. |
| 4 | Medium | Data leak between users: `POST /api/anomalies/check-now` returned new anomalies of **all** clients, and `/api/anomalies/count` counted them, for a user limited to a few clients. | Both filtered to the user's clients. |
| 5 | Medium | Secrets in logs: a failing Telegram / Discord / Slack webhook logged the full URL (the Telegram bot token is in the path, a Discord/Slack webhook URL is itself the secret) and returned it from the test endpoint. Shodan, ipinfo and Gemini keys sat in the query string, which ends up in connection-error messages. | Webhook errors are rebuilt without the URL; ipinfo and Gemini take the key in a header; the Shodan key (query string only) is masked in logs and errors. |
| 6 | Low | `/api/config-history/{id}` showed API keys, the SMTP password and webhook secrets in plain text in the diff, although Settings only ever shows them masked. | Diff shows `<secret xxxxxxxx>` (a per-process keyed fingerprint, so a change is still visible). |

Dependencies bumped while at it: uvicorn 0.58.0, Authlib 1.9.12,
python-multipart 0.0.35, PyYAML 6.0.5, qrcode 8.3.1; CI's ruff pinned to the
same 0.17.7 as `requirements-dev.txt`.

## Left as is (recommendations)

- The dashboard listens on plain HTTP by default and the session cookie is
  only `Secure` once HTTPS is on: turn on HTTPS (Settings -> Web) on any
  network you don't fully trust.
- Sync uses an admin API token of the primary, and `/api/sync/config` returns
  the threat-intel keys and notification credentials too. Use an `https://`
  primary URL; a read-only sync token scope would be the proper fix.
- `/api/export` and `data/config.backup.yaml` hold API keys in plain text and
  password hashes (documented in the export's README).
- Password re-checks (change password, turn off 2FA) aren't rate limited, so a
  stolen session could guess the current password online.
- Masked previews of secrets show their first and last character.
- With `network_mode: host` and `listen_address: 0.0.0.0`, port 53 must not be
  reachable from the internet (open resolver / amplification); keep it behind
  a firewall.
- A non-admin with `can_manage_proxy` may point a proxy domain's TLS cert/key
  paths at any file (e.g. another domain's Let's Encrypt key); it's not
  disclosed, but could be limited to that domain's own certificate folder.
