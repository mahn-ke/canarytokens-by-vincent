# canarytokens.by.vincent.mahn.ke

A self-hosted canary in the spirit of [Canarytokens](https://canarytokens.org), for one job: catching
whoever uses credentials scraped from a leaked `.env`. Nothing here talks to a third party.

## How it works

1. Scanners ask hetzner2 for `.env` files (`/.env`, `/.env.bak`, `/api/.env`, ...). NGINX's default
   server passes those requests to this service (`hosts/hetzner2/nginx/canary.conf` in
   [wazuh-by-vincent](https://github.com/mahn-ke/wazuh-by-vincent)).
2. Every fetch gets a Laravel-style `.env` with its own decoy SMTP login (`MAIL_HOST` is hetzner2,
   port 587). The login is generated here and stored with the fetcher's IP, path and user agent in
   SQLite (`data` volume). At most 20 new decoys per IP and hour; past that the newest is reused.
3. Credential harvesters test SMTP logins from `.env` files (CISA advisory AA24-016A on Androxgh0st).
   Port 587 reaches the SMTP listener here through NGINX's stream proxy (`canary-smtp.conf`), which
   passes the real client in a PROXY protocol header. It offers STARTTLS (self-signed certificate,
   made on first start) and AUTH PLAIN/LOGIN.
4. A decoy login is accepted and mail sent with it is swallowed, never relayed. Every event goes to
   Wazuh as syslog (`wazuh.manager:514/udp` on the `wazuh_default` network), where the user and the
   fetcher of the decoy are banned on hetzner2 for good (rules 100160, 100162).

| Event | srcip | Wazuh |
|---|---|---|
| `bait_served` | the fetcher | 100163, level 6 |
| `decoy_used` | whoever logged in with a decoy | 100160, level 12, permanent ban |
| `decoy_fetcher` | the fetcher of that decoy | 100162, level 7, permanent ban |
| `mail_attempt` | the decoy's user | 100164, level 7 |
| `auth_failed` | a login that is no decoy | 100161, level 5 |

`/healthz` answers `ok`. Only peers in `TRUSTED_PROXIES` (private ranges: NGINX on the host, through
Docker) may name the client in `X-Real-IP` or a PROXY header.

## Containers

| Service | Image | Ports |
|---|---|---|
| `canary` | `ghcr.io/mahn-ke/canarytokens-by-vincent/canary` (`images/canary`, built by `docker-bake.hcl`) | `127.0.0.1:3031` HTTP, `127.0.0.1:2587` SMTP |

It joins the external network `wazuh_default`, so wazuh-by-vincent must be deployed first.

## Testing

`tests/e2e.py <http host:port> <smtp port>` fetches a bait, logs in with its decoy over STARTTLS
(as `203.0.113.50`, through a PROXY header), sends a mail and tries a wrong login. Run it against a
local container (`docker run -p 127.0.0.1:18080:8080 -p 127.0.0.1:12587:2587 -e SYSLOG_HOST=127.0.0.1`),
never against hetzner2's public port: the decoy login would ban the machine running the test.
