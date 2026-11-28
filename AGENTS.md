# AGENTS.md

Guidance for AI agents (and humans) working in this repository. Keep it
current: when a guardrail or hard-won lesson changes, update it here.

---

## 0. READ FIRST — this checkout may be on the PRODUCTION DNS server

The repo is often cloned to `/root/goddns` on **sdns** (`sdns.myip.gr`), the
host that is **authoritative for the company's zones** and runs goddns in
production. A mistake here is a public DNS outage (mail, websites, PTRs).

What lives on that host (do not touch unless the user explicitly asks):

| What | Where |
|---|---|
| BIND config | `/etc/named.conf` (hand-owned), `/etc/named/goddns-zones.conf` (goddns-managed include) |
| Zones | `/var/named/*` — `myip.gr`, `ddns.myip.gr`, `_acme-challenge.*`, `syscode.gr`, `i-eglezakis.gr`, reverse `49.54.84.in-addr.arpa`, `116.153.194.in-addr.arpa`, `2a14:4281/4280::` ip6.arpa |
| goddns config | `/etc/goddns/goddns.conf`, `/etc/goddns/proxy.d/*.conf`, `/etc/goddns/tsig.keys`, `/etc/goddns/goddns.env`, `/etc/goddns/certs/` |
| goddns state | `/var/lib/goddns/goddns.db` (DDNS tokens, users, grants, API tokens, zone snapshots), `admin.secret`, `acme/`, `zonebackups/`, `zonelocks/` |
| Services | `goddns.service` (`serve`, user `goddns`, :8245 DDNS, :443/:80 proxy+admin, :5900 iDRAC console), `goddns-zoned.service` (root helper, `/run/goddns/zoned.sock`) |
| Binary | `/usr/bin/goddns` — installed from the rpm, never from a local build |
| Hand backups in `/root` | `*.hosts.bak*`, `*.pre-ngmtest-*`, `named.conf.bak.*`, `ddns.key.bak.*` — **never delete or "clean up"** |

### Never, without an explicit request from the user in this conversation

- Edit, move or delete anything under `/etc/named*`, `/var/named`, `/etc/goddns`, `/var/lib/goddns`.
- Run `goddns zone enable|disable` on the live config (it writes `/etc/goddns/editable-zones`).
- Run `rndc` (reload / reconfig / freeze / thaw / sync), `nsupdate`, `named-checkzone -o` into a live path, or restart/reload `named`, `goddns`, `goddns-zoned`.
- Run any `goddns` subcommand that writes against the live config: `goddns zone …` (create/delete/edit/enable/restore), `goddns record …`, `goddns token …`, `goddns user …`, `goddns apitoken …`, `goddns vhost set|del`, `goddns rotate-key`. Read-only ones (`-version`, `zone <name> -export`, `zone list`) are fine.
- Open the SQLite DB read-write. Inspect it only read-only (`sqlite3 -readonly`, or copy it to a scratch dir first).
- Install a locally built binary over `/usr/bin/goddns`, or `rpm -U` / `dnf` a package.
- `make release`, `make sync`, `make git` (they push / publish). Commit and push only when asked.

If a task seems to need any of the above, stop and ask. State exactly what
command, against what path, and how to roll it back.

### Tests and experiments

- Go is installed on sdns (`dnf install golang`), so `go test ./...`,
  `make test`, `make build` and `make rpm` run here. That is all safe: the
  tests are hermetic (below) and `./bin/goddns` is not the live binary.
- Every test must use `t.TempDir()` for named.conf, include, zone dir, lock dir,
  DB and proxy.d. Inject `Reconfig` / `Reload` / checkzone hooks — a test must
  never shell out to the real `rndc`, never dial `127.0.0.1:53` with a real key,
  and never rely on `config.defaults()` paths (`/etc/named/goddns-zones.conf`,
  `/var/named`, `/var/lib/goddns/goddns.db`). New tests that construct a
  `zonemgr.Manager` or `config.Config` set every path explicitly.
- Manual experiments: use a throwaway zone in a scratch BIND or a test VM.
  Never test zone CRUD on `myip.gr` or the reverse zones.
- New examples in docs use `example.com` / `192.0.2.0/24` placeholders. Never
  commit bcrypt hashes or TSIG secrets; redact them when quoting live config.

---

## 1. Hard invariants (from BACKLOG.md — do not break)

- goddns **never changes a zone's ownership model**: it never adds an
  `update-policy` to a zone. Dynamic zone → RFC 2136 UPDATE; goddns-managed,
  `editable_zones_file` or legacy `editable_zones` static zone → in-place file
  edit via `goddns-zoned`; anything else → read-only.
- `editable_zones_file` (`/etc/goddns/editable-zones`) is written only by root
  (`goddns-zoned` for the UI, or the CLI), never by the daemon. Enable always
  re-runs the preflight on the root side.
- goddns **never edits `named.conf`**. Its zones live in the one managed include.
- goddns **never rewrites its own `goddns.conf`**. It writes only `proxy.d/<host>.conf`
  fragments (and the DB). The unit keeps `/etc/goddns` read-only except `proxy.d`.
- The internet-facing daemon never writes `/var/named`; static-zone writes go
  through the root helper `goddns-zoned`.
- Every operator action goes through `internal/service` (role + grant check +
  audit). No transport (admin UI, API, CLI) calls lower layers directly.

---

## 2. Layout

- `cmd/goddns` — CLI + `serve` / `zoned` entry points.
- `internal/config` — TOML loader, hot reload, proxy.d merge.
- `internal/service` — the one funnel for operator actions.
- `internal/admin` — web UI (thin front over service). `internal/api` — `/api/v1`.
- `internal/store` — SQLite (records, users, grants, api_tokens, snapshots, proxy_traffic).
- `internal/zonemgr`, `zonefile`, `filezone`, `zoned`, `recordmut`, `named` — zone side.
- `internal/proxy`, `vhostmut`, `tlsmgr` — reverse proxy, proxy.d fragments, certs.
- `BACKLOG.md` is the roadmap; `docs/PHASE*.md` the design notes.

## 3. Build / test / release

```bash
make test     # go test ./... + packaging script check
make build    # ./bin/goddns (not installed anywhere)
make rpm      # packaging/rpm/RPMS/*/goddns-*.rpm
```

Release flow: `make rpm` → `make sync` (to repo.nixpal.com) → `yum update goddns`
on the hosts. `make sync`, `make release` and the `yum update` / `rpm -U` on
sdns change things outside this checkout: do them only when the user asks in
this conversation. After an upgrade check `systemctl status goddns goddns-zoned`
and `journalctl -u goddns -n 50`; rollback is `dnf downgrade goddns` (or
`rpm -U --oldpackage` of the previous rpm).
