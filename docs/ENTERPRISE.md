# Running NCC in an organisation

This guide covers the settings and habits that matter once more than one person relies on
Network Control Centre: who may do what, how to watch it, how to keep its secrets and how to
back it up. Every setting named here is in [config.example.yaml](../config.example.yaml).

## Roles

Each user has one role. A higher role can do everything a lower one can.

| Role | Can | Typical holder |
| --- | --- | --- |
| viewer | See every page, inventory, topology, DNS zones, VMs, storage and smart-home state. | Help desk, auditors |
| operator | Also: change DNS records (plan + apply), poll a connection now, power VMs on and off, create storage folders and snapshots, control smart-home devices, label IoT devices, ask the assistant for a plan. | Network and systems operators |
| admin | Also: add, edit and remove connections and their credentials, users, the vault, certificates, VLAN and Wi-Fi changes, VM settings and deletion, the audit log and its export. | The team that owns NCC |

Every write is checked on the server, never only in the browser, and needs a CSRF header as
well as the session cookie. Sign-ins last `session_ttl` (default 12h, 5m to 720h); changing or
resetting a password signs that user out everywhere. After 8 failed sign-ins for the same name within 15 minutes, from any address, that name is locked for the rest of the window (recorded as `login.locked` in the audit log; a good sign-in clears the count, and a restart does too). Names that don't exist are counted the same way, so the answer never shows which accounts are real. Turn on two-factor sign-in (Settings,
"Two-factor sign-in") for every admin.

## Single sign-on

Connect a directory on the Identity page and turn on *Let this directory's people sign in to NCC*.
Active Directory, FreeIPA, OpenLDAP and JumpCloud check the password directly; Entra ID, Okta,
Keycloak and Google Workspace add a *Sign in with ...* button (OpenID Connect). Map directory
groups to roles per connection: the highest role of any matching group applies, "everyone else"
can default to viewer or operator, and people in no listed group cannot sign in. Roles follow the
groups at every sign-in. NCC's own accounts are always checked first, so a directory outage
cannot lock you out.

## Limiting who can change a connection

By default a role applies to every connection. To keep a router, DNS server or firewall for
the people who own it, an admin lists its writers: `PUT /api/targets/{id}/writers` with
`{"users": ["anna", "token:ci"]}`. From then on only those names (and admins) can use any
operator-level change on that connection: DNS records, VLAN, Wi-Fi and firewall changes,
poll now, the assistant's plans, and so on. Everyone else can still see it. A refused change
answers 403 and is recorded as `access.denied` in the audit log. An empty list lifts the
limit. Editing the connection keeps the list.

## API tokens

For scripts and CI, an admin creates a token with `POST /api/tokens` (`name`, `role`, `days`;
default 90 days, at most 365). The secret (`ncc_...`) is returned once; only its hash is kept.
Send it as `Authorization: Bearer ncc_...`: no cookie or CSRF header is needed. A token has
one role like a user, appears in the audit log as `token:<name>`, and is revoked with
`DELETE /api/tokens/{id}`. Tokens can never manage users, tokens or sign-in settings.

### Teams

Settings → Teams (or `GET/POST /api/teams`, `PUT /api/teams/{id}/members` and `/grants`) groups
people and gives each team a role of `viewer` or `operator` on chosen connections. Once a
connection has a writer list or any team grant, only admins, its listed writers and members of a
team with the `operator` role on it can change it; everyone else can still see it. The global
role stays the ceiling: a team can let an operator change a limited connection, never lift
anyone above their own role. Team changes are audited and deleting a connection removes its
grants. API tokens can be team members (`token:<name>`) but cannot edit teams.

## Audit log

Every change, sign-in and failed sign-in is written to a hash-chained audit log, so an edited
or deleted row is detected by **Audit Log → Verify chain**. Admins can download it as CSV or
JSON Lines (`GET /api/audit/export?format=csv` or `?format=jsonl`, with the hash columns so the receiver can check the chain) to keep it in a SIEM. The
download itself is recorded. Cells that a spreadsheet would run as a formula are escaped.

### Forwarding to syslog

Set `audit.syslog.address` (and `network: tcp` if you want delivery over TCP) and every audit
entry is also sent to your collector as an RFC 5424 message the moment it is written, with the
entry id and hash in the structured data. Sending never blocks or fails the action: if the
collector is down, NCC reconnects and the message is dropped (the database copy is complete, and
the CSV/JSONL export fills any gap).

## Health, readiness and metrics

| Endpoint | Use |
| --- | --- |
| `GET /api/health` | Liveness: the process answers. Returns the version. |
| `GET /api/ready` | Readiness: 200 while the database answers, 503 when it doesn't. A sealed vault still counts as ready (the UI is needed to unseal it); the answer and `ncc_vault_sealed` say so. Use it for load balancers. |
| `GET /metrics` | Prometheus metrics when `metrics.enabled` is true: HTTP requests by method and status, durations, polls by connection type and result, connections by state, vault sealed. Protect it with `metrics.token_file`. |
| `ncc healthcheck` | The same as `/api/ready` from inside the container; the Docker image's `HEALTHCHECK` uses it. |

## Logging and request IDs

`log.format: json` writes one JSON object per line on stderr for Loki, Elastic or Splunk;
`log.level` picks the detail. Every request gets an `X-Request-ID` (kept from the caller when it
is a sensible value), which appears in the access log and the response, so a user's error can
be matched to the log line.

Behind a reverse proxy, list it in `trusted_proxies`. NCC then uses the client address from
`X-Forwarded-For` for the sign-in rate limit, the access log and the audit log. Addresses from
anyone else are ignored, so the header cannot be forged.

## Secrets

Device credentials never leave the vault: the API returns them only to admins who ask to
reveal one, and that is audited.

- **Local vault** (default): AES-GCM, sealed until unlocked with the passphrase. For unattended
  starts use `vault.passphrase_file` (mode 600) or `NCC_VAULT_PASSPHRASE`.
- **HashiCorp Vault**: KV v2 with AppRole or a token. Keep the token or secret id out of the
  config with `vault.token_file` / `vault.secret_id_file` (a Docker or Kubernetes secret, a
  systemd credential). Vault Enterprise namespaces are supported.

## TLS

NCC serves HTTPS itself (`tls_cert`/`tls_key`, or a self-signed certificate in `data_dir`), or
plain HTTP behind a proxy that terminates HTTPS (`plain_http` + `behind_tls_proxy` so cookies keep
the Secure flag). Connections to devices verify their certificates, or pin a fingerprint the
first time (trust on first use) for appliances with self-signed certificates.

## Checking a configuration

`ncc -config config.yaml -check-config` validates the file and exits: unknown keys are reported
as warnings, and impossible values (a bad listen address, a poll interval under 5s, half a TLS
pair, an unknown vault backend) as errors naming the setting. NCC does the same at startup.

## Backup and restore

Everything NCC keeps is in `data_dir`: `ncc.db` (SQLite: connections, users, audit log,
history and, with the local vault, the encrypted secrets) and the generated TLS certificate. Back up the whole directory, and the vault
passphrase separately; without the passphrase the vault cannot be opened. For a consistent copy
while NCC runs use `sqlite3 ncc.db ".backup ncc-backup.db"`. To restore, stop NCC, put the
files back and start it.

## Not done yet

These are planned but not part of NCC today:

- Running several NCC instances against one database (it is a single process with SQLite).
