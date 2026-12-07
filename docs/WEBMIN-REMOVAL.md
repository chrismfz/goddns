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

## Cut-over runbook (Phase 1, last item)

Inventory (2026-12-06, read-only):

- **Static zones**: `myip.gr` and `49.54.84.in-addr.arpa` are already
  enabled. goddns's own enable preflight passes for the rest, all with
  surgical edits possible: `116.153.194.in-addr.arpa`,
  `0.8.2.4.4.1.a.2.ip6.arpa`, `1.8.2.4.4.1.a.2.ip6.arpa`, `syscode.gr`,
  `i-eglezakis.gr`. Each one transfers to localhost (AXFR), which the zone
  page and the history need. The dynamic zones (`ddns.myip.gr`, both
  `_acme-challenge.*`) are RFC 2136 and need nothing.
- **Webmin**: `webmin-2.680-1` (no usermin/virtualmin), miniserv on :10000
  (IPv4 + IPv6). There is no host firewall (firewalld off, nftables has no
  rule for 10000), so it's open to whatever reaches sdns.
- **Webmin's backup**: root's crontab `@daily
  /etc/webmin/backup-config/backup.pl 176925705614686` → `/mnt/vault/sdns/configs-*.tar.gz`
  (bind8, exports, net, sshd, useradmin, webmin, servers, acl). It runs
  without miniserv, so stopping Webmin doesn't stop it.
- **certbot**: `renewal-hooks/deploy/webmin.sh` copies the wildcard cert
  into miniserv.pem and restarts webmin. `goddns.sh` and
  `stage-wildcard.sh` don't depend on Webmin.
- **goddns backup**: `goddns-backup.timer` is enabled. Its first nightly run
  is 2026-12-07 00:33; one manual run is on the vault so far.

Each step: an explicit OK, then the commands, then the check. Nothing
here restarts or reloads named.

**0. Before (read-only + copies)** — done 2026-12-06 19:33 (`TS=20261206-193313`; also `editable-zones.bak-$TS`).

    TS=$(date +%Y%m%d-%H%M%S); echo "$TS" > /root/deploy-snap/LAST
    scripts/zone-snapshot.sh /root/deploy-snap/$TS-before
    goddns backup -dest /root/deploy-snap/$TS-backup -keep 0
    tar -C / -czf /root/deploy-snap/$TS-etc-webmin.tar.gz etc/webmin
    crontab -l > /root/deploy-snap/$TS-root.crontab

**1. Enable the static zones for editing.** This writes only
`/etc/goddns/editable-zones`; no zone file is touched until someone edits.

    for z in 116.153.194.in-addr.arpa 0.8.2.4.4.1.a.2.ip6.arpa \
             1.8.2.4.4.1.a.2.ip6.arpa syscode.gr i-eglezakis.gr; do
      goddns zone enable "$z" -y
    done

Check: each zone page shows the add/edit controls; `zone-snapshot.sh` into
`$TS-after` and `diff -r` against `$TS-before`, every zone byte-identical.
Rollback: `goddns zone disable <zone> -y`.
— **Done 2026-12-06 19:33**: all 7 static zones are now edited in place, as
the daemon sees it; every zone is byte-identical in the after-snapshot; the
zone files' mtimes are unchanged and named wasn't reloaded.

**2. Smoke test on a throwaway zone, never a live one (AGENTS.md §0).**
In the UI, create `cutover-test.invalid` (nothing in the world points
there). Then:
- add records with the forms (A, MX, an SPF, a TXT with quotes);
- edit one;
- delete one;
- restore an earlier snapshot from its history page;
- delete the zone.

Check: every step shows a confirm + diff, and the audit log has each one.
— **Done 2026-12-06 19:36–19:41 in the UI**:
- The zone was created, then records were added with the forms: an A, an SPF via the helper, a TXT with quotes, a backslash and Greek, and an MX. The dotted-target warning showed.
- An MX whose target had no address was **refused by named-checkzone at apply**, with nothing written.
- A TXT was edited (one replace) and deleted; the SPF was deleted, then put back by **restore** of snapshot #74 (pre-restore snapshot #75 taken; `dig` answers the SPF again).
- The zone was deleted, and its file moved aside to `.deleted-…`.
- Every write is in the audit log as `via=zoned`, and every real zone is byte-identical before and after.

Follow-ups it found:
- **(a)** the confirm page doesn't run checkzone, so a refusal shows only at apply, on a dead-end "back to dashboard" page, and refused writes aren't logged;
- **(b)** non-ASCII TXT shows as `\DDD` escapes in the table, the confirm page and the edit form;
- **(c)** the history page shows a restore's own result only after the next poll (up to 5 min);
- **(d)** SPF helper: import a provider's pasted SPF record into the fields;
- **(e)** the SPF checkboxes' labels aren't tied to the inputs (accessibility).
— **(a)–(e) fixed in #89**, which also refuses the SPF import's dangerous cases: it keeps term order for qualified mechanisms and adds no `all` after `redirect=`. Deployed 2026-12-06 (goddns 2026.12.06-1.175947): zones byte-identical, config unchanged.

**3. Stop using Webmin (keep it installed for now).**

    mv /etc/letsencrypt/renewal-hooks/deploy/webmin.sh /root/deploy-snap/$TS-webmin.sh
    systemctl disable --now webmin

Check: `ss -ltnp | grep 10000` is empty, and the deploy dir has only
`goddns.sh` and `stage-wildcard.sh`. (`certbot renew --dry-run` doesn't run
deploy hooks, so it proves nothing here; the next real renewal does.)
— **Done 2026-12-06 20:37** (`TS=20261206-203713`): the hook was moved to
`/root/deploy-snap/$TS-webmin.sh`, and Webmin was stopped and disabled. Nothing
listens on 10000, the deploy dir has only `goddns.sh` and `stage-wildcard.sh`,
and Webmin's backup cron is kept. CFM already limited 10000 to cfm.allow
before this. Logged in /root/OPS.md. Webmin's backup keeps running from
cron. Rollback: move the hook back, `systemctl enable --now webmin`.

**4. After ≥ 7 nightly goddns backups on the vault, each verified**
(`goddns backup -verify <archive>`), remove Webmin's backup job and the
package:

    crontab -l | grep -v '/etc/webmin/backup-config/backup.pl' | crontab -
    dnf remove webmin

Check: `rpm -q webmin` reports it isn't installed, and root's crontab has
no Webmin line. Webmin's old `configs-*` archives stay on the vault.
Rollback: `dnf install webmin-2.680` (a webmin.com repo, or the rpm),
restore `$TS-etc-webmin.tar.gz` and `$TS-root.crontab`, move `webmin.sh`
back.

**5. Docs.** Tick the cut-over, and update AGENTS.md §0's host table (no
Webmin; the enabled zones).

## Log

- 2026-12-06 — plan written; Phase 1 backup started (`goddns backup`,
  `goddns-backup.timer`; README "Backup and restore").
- 2026-12-06 — backup reviewed twice (#84: owners/modes/dirs, DB dedup,
  named.conf fallback fixed), deployed, timer enabled on sdns, first run
  to the vault verified.
