# Retiring Webmin on sdns — plan and progress

Goal: everything Webmin is used for on sdns (the company's authoritative DNS:
myip.gr, the reverse zones, customer zones) is done in goddns, so Webmin can
be uninstalled. Keep this file current: tick a box in the PR that does it,
and add what we learn.

Status legend: `[x]` done and deployed · `[~]` in progress · `[ ]` open.

## What Webmin does on sdns today (checked 2026-12-06)

- **Daily config backup** (`/etc/webmin/backup-config`, 00:00) to the NFS vault
  `/mnt/vault/sdns/configs-YY-MM-DD-*.tar.gz` (15 kept): named.conf, the
  static zone files, `/etc/named/`, `goddns-zones.conf`, `tsig.keys`, sshd,
  users (`passwd`/`shadow`/`group`), exports, hosts, resolv.conf, network,
  the letsencrypt live cert. It does **not** include the dynamic zones
  (`ddns.myip.gr` and their `.jnl` journals) nor goddns's state
  (`/var/lib/goddns`: goddns.db, auth.db, mfa.key).
- Listens on `0.0.0.0:10000`; its log is mostly internet scanners, plus a
  failed `admin` login on 2026-12-03. No real use shows in its access log.
- A certbot deploy hook copies the wildcard into Webmin and restarts it.

## The wildcard certificate (not a Webmin dependency)

certbot (`certbot-renew.timer`) renews `myip.gr`, `*.myip.gr`,
`*.internal.myip.gr` with `dns-rfc2136` and the TSIG key `acme-key`, writing
`_acme-challenge` TXT records straight into BIND (the `_acme-challenge.myip.gr`
and `_acme-challenge.internal.myip.gr` dynamic zones). Deploy hooks in
`/etc/letsencrypt/renewal-hooks/deploy/`:

- `goddns.sh` → copies it to `/etc/goddns/certs` (keep)
- `stage-wildcard.sh` → `/home/certpull` for the other servers (keep)
- `webmin.sh` → Webmin's miniserv.pem + restart (**delete with Webmin**)

## Plan

### Phase 1 — what Webmin covers today (needed to uninstall it)

- [x] **Backup**: `goddns backup` + `goddns-backup.timer` — BIND config and
      every zone file BIND serves (dynamic ones with their journals), goddns
      config and state (consistent SQLite copies, mfa.key), plus the system
      files Webmin's job had (configurable), verified after writing, N kept,
      to the NFS vault. Replaces Webmin's daily job.
      Checked on sdns before merging: one run = 108 files / 79 KB, verified;
      a **superset** of Webmin's latest archive (nothing of Webmin's missing),
      plus the dynamic zones + journals and goddns's state. After the review
      fixes: restored with GNU tar into an empty dir, every owner/group/mode
      matches the live files (tsig.keys goddns:named 640, proxy.d 2770,
      journals named:named), and the restored goddns.db/auth.db pass
      integrity_check with their data.
      Deployed 2026-12-06 (goddns 2026.12.06): `/etc/goddns/backup.env` →
      `/mnt/vault/sdns`, 15 kept, extras = what Webmin's job had (sshd,
      users, exports, hosts, resolv.conf, network, /etc/letsencrypt);
      `goddns-backup.timer` enabled (00:30 ± 10 min). First run via systemd:
      144 files, verified, next to Webmin's `configs-*` (untouched).
      Both jobs run side by side until the cut-over; Webmin's is turned off
      then.
- [x] **Record forms**: add / edit / delete per type (A, AAAA, CNAME, MX, TXT,
      SRV, CAA, PTR, NS) instead of raw zone-file lines; helpers with syntax
      checks for MX, SPF, DKIM, DMARC.
      Built: per-type forms + SPF/DKIM/DMARC helpers (no JS), edit = one
      atomic replace (service + zoned `replace`, refuses a stale old record),
      CNAME-conflict refusal and SPF/DMARC warnings against the live zone.
      Review (#86) fixed: the stale-check is inside the write (`ddns.Require`:
      RFC 2136 prerequisite / locked file check), exact TXT round trip, the
      API add runs the same checks. Re-review fixed: multi-line TXT never
      silently shortened, TTL-vs-RRset warning, one AXFR less per apply.
      Deployed 2026-12-06 (goddns 2026.12.06-1.163825): every static zone
      byte-identical before/after, config unchanged.
- [x] **Reverse zones**: wizard from a prefix (IPv4 /24, IPv6 nibble zones) to
      the zone name; PTR helper (IP + hostname → PTR in the right zone).
      Enable the existing reverse zones for editing.
      Built (#87): a prefix in "new zone" / `goddns zone create`
      becomes its reverse zone (several zones listed, /25+ refused: RFC 2317);
      the PTR form takes the IP; zones → "add a PTR by IP address" finds the
      zone (a user: only theirs); PTR check warns when the host's A/AAAA
      doesn't point back (when its zone is served here and readable).
      Review fixed: /ptr only uses editable zones (says "enable it"
      otherwise), a warning for records shadowed by a more specific zone,
      the RFC 2317 delegated-name hint, CNAME/wildcard-aware forward check.
      Deployed 2026-12-06 (goddns 2026.12.06-1.165352): zones byte-identical,
      config unchanged. Enabling the existing reverse zones is part of the
      cut-over (until then /ptr says they aren't enabled).
- [x] **Restore for static zones** from a snapshot (today the UI restores
      dynamic zones only; static ones have snapshots, diffs and pre-edit file
      backups, restorable only via `goddns zone import` on the CLI).
      Built (#88): the history page's restore works on enabled
      static zones — the record delta (as for dynamic zones) applied as ONE
      guarded batch of add/del ops in the file through goddns-zoned (a new
      `batch` action; never a whole file — PHASE4 S2/S3 unchanged), with a
      pre-restore snapshot so it is undoable. `goddns record restore` goes
      through the service too (works on static zones; no goauth opened).
      Deployed 2026-12-06 (goddns 2026.12.06-1.172454): zones byte-identical,
      config unchanged.
- [ ] **Cut-over**: enable the remaining static zones (116.153.194, both
      ip6.arpa, syscode.gr, i-eglezakis.gr) for editing; delete the
      `webmin.sh` certbot hook; `dnf remove webmin`; close :10000; disable
      Webmin's backup job only after goddns's has run for a while.

### Phase 2 — the rest of the wish list

- [ ] **UI/UX for customers**: users and customers will use the panel, so a
      redesign — a mockup first, then a modern look (JS/CSS welcome) over the
      same no-JS forms (progressive enhancement; CSP and CSRF unchanged).
- [ ] **Undo one change** from a zone's history diff (a single record, not the
      whole zone).
- [ ] **Zone owner from the zone page** (grant / revoke there, not only on the
      users page).
- [ ] **Shared zones**: a grant that lets a user create only their own names
      (DDNS) in a zone like `ddns.myip.gr`, without seeing or touching others'.
- [ ] **User-owned proxy vhosts**, with an upstream policy (no proxying into
      internal networks — SSRF).
- [ ] **API for WHMCS / mycs**: users via API, structured (JSON per type)
      records, OpenAPI docs; then the WHMCS module / mycs integration.
- [ ] **Passkeys** (needs goauth: let a TOTP account sign in with a passkey).

## Log

- 2026-12-06 — plan written; Phase 1 backup started (`goddns backup`,
  `goddns-backup.timer`; README "Backup and restore").
- 2026-12-06 — backup reviewed twice (#84: owners/modes/dirs, DB dedup,
  named.conf fallback fixed), deployed, timer enabled on sdns, first run
  to the vault verified.
