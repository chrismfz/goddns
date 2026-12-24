# AGENTS.md

Guidance for AI agents (and humans) working in this repository. Keep it
current: when a guardrail or hard-won lesson changes, update it here.

---

## 0. READ FIRST — this checkout may be on the PRODUCTION DNS server

The repo is often cloned to `/root/goddns` on **sdns** (`sdns.myip.gr`), the
host that is **authoritative for the company's zones** and runs goddns in
production. A mistake here is a public DNS outage (mail, websites, PTRs).
`myip.gr` holds the hostnames of **every server of AS216285**, and the reverse
zones their PTRs: treat any change that can touch zone data as high-risk.

What lives on that host (do not touch unless the user explicitly asks):

| What | Where |
|---|---|
| BIND config | `/etc/named.conf` (hand-owned), `/etc/named/goddns-zones.conf` (goddns-managed include) |
| Zones | `/var/named/*` — `myip.gr`, `ddns.myip.gr`, `_acme-challenge.*`, `syscode.gr`, `i-eglezakis.gr`, reverse `49.54.84.in-addr.arpa`, `116.153.194.in-addr.arpa`, `2a14:4281/4280::` ip6.arpa |
| goddns config | `/etc/goddns/goddns.conf`, `/etc/goddns/proxy.d/*.conf`, `/etc/goddns/tsig.keys`, `/etc/goddns/goddns.env`, `/etc/goddns/certs/` |
| goddns state | `/var/lib/goddns/goddns.db` (DDNS records, grants, API tokens, zone snapshots, the pre-goauth users table), `auth.db` + `sessions.db` + `mfa.key` (goauth: logins, sessions, TOTP — `mfa.key` encrypts the TOTP secrets), `admin.secret` (CSRF key), `acme/`, `zonebackups/`, `zonelocks/` |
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

**Name:** the product is being renamed goddns → **mydns**, in steps. Today only
what a person reads in the web UI (menu, titles, page text) and the
authenticator label says mydns. The repo, Go module, binary, units, system user,
`GODDNS_*` env, `/etc`, `/var` and `/run` paths and the package are still
`goddns`: don't mass-replace them, a running host depends on each. New UI text
says mydns; a command or path in it keeps its real name (`TestPagesSayMydns`).

---

## 1. Hard invariants (from BACKLOG.md — do not break)

- goddns **never changes an existing zone's ownership model**: it never adds an
  `update-policy` to a zone that exists. Dynamic zone → RFC 2136 UPDATE;
  goddns-managed, `editable_zones_file` or legacy `editable_zones` static zone →
  in-place file edit via `goddns-zoned`; anything else → read-only.
  *Revised 2026-12-07 with Chris's OK* (docs/PROPOSAL-customer-dyn-subzone.md):
  goddns may **create** a dynamic CHILD zone — the DynDNS wizard's
  `<label>.<parent>`, in the managed include, under a static zone edited here —
  with `update-policy { grant <tsig_name> subdomain <zone>. A AAAA; }` for its
  own DDNS key only. zonemgr refuses a dynamic zone that isn't inside a zone
  served here; removing it is a normal managed delete.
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
  `Service.Audit` writes the log line and keeps the action in goddns.db (the
  Activity page, `goddns activity`); `ParseAuditLine` reads the same format
  back from old logs, so change the two together.

---

## 2. Layout

- `cmd/goddns` — CLI + `serve` / `zoned` entry points.
- `internal/config` — TOML loader, hot reload, proxy.d merge.
- `internal/service` — the one funnel for operator actions.
- `internal/admin` — web UI (thin front over service). `internal/api` — `/api/v1`.
- `internal/store` — SQLite goddns.db (records, grants, api_tokens, snapshots, proxy_traffic, audit; the old users table only for the one-time migration).
- `internal/accounts` — logins via goauth (github.com/chrismfz/goauth); `acctest` opens one in a test's temp dir.
- `internal/zonemgr`, `zonefile`, `filezone`, `zoned`, `recordmut`, `named` — zone side.
- `internal/proxy`, `vhostmut`, `tlsmgr` — reverse proxy, proxy.d fragments, certs.
- `BACKLOG.md` is the roadmap; `docs/PHASE*.md` the design notes.

## 3. Build / test / release

```bash
make test     # go test ./... + packaging script check
make build    # ./bin/goddns (not installed anywhere)
make rpm      # packaging/rpm/RPMS/*/goddns-*.rpm
```

`make rpm` writes the build's version into a copy, `build/rpm/goddns.spec`, and
leaves the tracked `packaging/rpm/SPECS/goddns.spec` alone: its `Version:`/
`Release:` are placeholders, so a build doesn't block the next `git pull`.

Release flow: `make rpm` → `make sync` (to repo.nixpal.com) → `yum update goddns`
on the hosts. `make sync`, `make release` and the `yum update` / `rpm -U` on
sdns change things outside this checkout: do them only when the user asks in
this conversation. After an upgrade check `systemctl status goddns goddns-zoned`
and `journalctl -u goddns -n 50`; rollback is `dnf downgrade goddns` (or
`rpm -U --oldpackage` of the previous rpm).

---

## 4. Review and deploy gates (mandatory)

goddns edits the zones that name every server of AS216285. A bug here is an
outage, so these gates are not optional, for humans or agents.

### Before every merge

1. `make test` and `go vet ./...` pass, and new behaviour has tests (hermetic,
   §0).
2. **A code review of the PR** (`/code-review high <PR#>` in Claude Code, or a
   human reviewer). Every finding is either fixed or answered on the PR with
   why it is skipped. Re-review if the fixes are non-trivial.
3. A change to anything that **writes zone data or the allowlists**
   (`filezone`, `recordmut`, `zonemgr`, `zoned`, `ddns`, `service/records`,
   `service/zone*`) also needs a reviewer to confirm that:
   - the hard invariants of §1 still hold, and
   - the write goes through `goddns-zoned` or the service layer, never around them.
4. A design decision written in `docs/PHASE*.md` or `BACKLOG.md` is changed
   only with the user's explicit OK, and the doc records the revision.

### Before every deploy to sdns (`rpm -U` / `yum update`, a migration)

The user asks for it in this conversation (§0). Then, from the checkout (`cd /root/goddns`):

```bash
TS=$(date +%Y%m%d-%H%M%S); mkdir -p /root/deploy-snap; echo "$TS" > /root/deploy-snap/LAST
cp -a /etc/goddns/goddns.conf /etc/goddns/goddns.conf.bak-$TS
sqlite3 /var/lib/goddns/goddns.db ".backup /var/lib/goddns/goddns.db.bak-$TS"
[ -f /var/lib/goddns/auth.db ] && sqlite3 /var/lib/goddns/auth.db ".backup /var/lib/goddns/auth.db.bak-$TS"
[ -f /var/lib/goddns/mfa.key ] && cp -a /var/lib/goddns/mfa.key /var/lib/goddns/mfa.key.bak-$TS
scripts/zone-snapshot.sh /root/deploy-snap/$TS-before      # read-only AXFR export; must exit 0
goddns backup -dest /root/deploy-snap/$TS-backup -keep 0    # full verified archive (zones+journals, DBs, mfa.key);
                                                          # an installed goddns without `backup`: use ./bin/goddns (make build)
rpm -q goddns                                             # note the rollback version
```

`TS` is saved to `/root/deploy-snap/LAST` because the after-deploy steps
usually run in another shell (an agent's shell state does not persist).

### After every deploy

```bash
TS=$(cat /root/deploy-snap/LAST); [ -n "$TS" ] || echo "no LAST — run the before-deploy steps first"
systemctl is-active goddns goddns-zoned
journalctl -u goddns -n 50 --no-pager      # no WARNING/fatal you didn't expect
scripts/zone-snapshot.sh /root/deploy-snap/$TS-after       # must exit 0
diff -r /root/deploy-snap/$TS-before /root/deploy-snap/$TS-after
```

- Every static zone must be **byte-identical** before and after, unless the
  change was meant to edit it: `myip.gr`, the reverse zones, `syscode.gr`, etc.
  Dynamic ones (`ddns.*`, `_acme-challenge.*`) may differ.
- Also check: the DDNS endpoint on :8245 and the admin login page answer as before.
- Logins: `goddns user list` shows every expected login, and an admin can sign
  in to the UI.
- If anything is off, roll back first, investigate second:
  - `dnf downgrade goddns-<previous>`
  - restore the `.bak-$TS` config
  - `systemctl restart goddns goddns-zoned`
  - A rollback to a version before goauth uses goddns.db's old users table
    again: logins added, removed or re-passworded since then are not in it.
