# Proposal: per-login grants for single DDNS names and proxy hosts

Status: **approved by Chris 2026-12-07, implemented** (branch name-grants).
Decisions: revoke replaces the token by default; a user may turn an assigned
proxy host off and on; a user sees its host's upstream; several logins may
hold one name.

Differences from the draft, as built:
- a user's nav always shows "Proxy hosts" (the page says none is assigned),
  like DynDNS; hiding it would need a per-request lookup on every page.
- the user-disable path does not (yet) offer to replace tokens of assigned
  names; disabling still ends the login's sessions.
- no user-role proxy API yet (`/api/v1/vhosts` stays admin scope); the admin
  API has `PUT|DELETE /api/v1/users/{user}/names/{kind}/{name}`.
- the "Found while reading" Lookup bug was fixed first, in #110.
Mockup: board 12 of the "goddns UI mockup" Design artifact.

## The ask

An admin assigns one DDNS name (e.g. `liakos.ddns.example.com`) or one proxy
host to a `user`-role login, without granting the whole zone. That login then
sees and manages only that name or host.

## Today (what the code does)

- `zone_grants(user, zone)` → `authZone` lets a user act on a granted zone.
- `DDNSList` / `ddnsRecord`: a user sees a record only if **it created it**
  (`records.owner = user`) **and** still holds the record's zone. An admin's
  record in a granted zone stays invisible to the user, on purpose.
- `store.Lookup` honours a user-owned token only while the owner is enabled
  and holds the zone; admin-made records (`owner = ''`) always work.
- Proxy hosts: every `Vhost*` service call is `requireAdmin`. Hosts come from
  `goddns.conf` (never rewritten by goddns) or `proxy.d/<host>.conf[.disabled]`
  fragments (goddns-managed, also hand-edited).

## Data model — recommendation: a grant table in goddns.db

```sql
CREATE TABLE IF NOT EXISTS name_grants (
    user       TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('ddns','proxy')),
    name       TEXT NOT NULL,      -- ddns: fqdn without trailing dot; proxy: normHost(host)
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (kind, name, user)
);
CREATE INDEX IF NOT EXISTS idx_name_grants_user ON name_grants(user);
```

Why not an owner column / a field in the fragment:

| Option | Problem |
|---|---|
| Re-use `records.owner` | `owner` means "who created it", and drives two things we must not trigger: `PurgeUser` **deletes** a user's records (deleting liakos would delete an admin-made record), and `Lookup` would then require a zone grant liakos doesn't have → the device's token stops working. |
| `owner = "…"` in `proxy.d/<host>.conf` | Hosts defined in `goddns.conf` could never be assigned (goddns never rewrites goddns.conf). A hand edit can drop the line silently. Authorization data would live in a file the proxy reads, outside the DB that holds every other grant and outside the backup/audit path of grants. |
| **`name_grants` table** | Same shape and lifecycle as `zone_grants`; works for base-config and fragment hosts alike; survives disable/enable (the `.conf` → `.conf.disabled` rename), since it is keyed by host. |

Several logins may hold the same name (PK includes `user`), e.g. a customer
and their IT person. The UI shows one owner chip per login.

Granting checks: DDNS — a record with that FQDN must exist (the admin creates
it first, as today). Proxy — the host must be in `VhostList` (enabled or
disabled). Exact name only: a name grant never covers sub-names.

## What a user with a name grant can do

| | DDNS name | Proxy host |
|---|---|---|
| See it in its list | yes (chip "assigned to you") | yes |
| Set-up help (router/MikroTik/cron/URL) | yes | — |
| New token (rotate) | **yes** | — |
| Last IP / last update / last seen | yes | — |
| Upstream, who-can-open, mode | — | **read-only** |
| Traffic, 7 d / this month | — | yes, its host only |
| Disable / enable | — | **yes**, managed fragments only; a `goddns.conf` host shows "defined in the base config, ask us" |
| Delete, change TTL, rename | no (admin) | no |
| Edit upstream, ACL, BMC, console ports, remove | — | no (admin) |
| Create another name | no | no |

Service layer (the one funnel, §1): new `authName(a, kind, name)` = admin, or
user holding a name grant. `ddnsRecord` becomes: admin → ok; user → (owner =
user and zone granted) **or** name grant. `DDNSList` for a user = today's set
∪ records with a name grant, de-duplicated. New `VhostListMine`,
`VhostSetDisabled(a, host, bool)` (refuses a base-config host). `DDNSDel`,
`VhostSet`, `VhostRemove` stay admin-only (`DDNSDel` keeps today's rule for a
user's own record in a granted zone).

Nav for a user: Zones only if it holds a zone grant; DynDNS if it holds a zone
grant or a ddns name grant; Proxy hosts if it holds a proxy grant. Empty pages
are never shown.

## Token validity

Assigning does **not** change `records.owner`, so an admin-made record keeps
an always-valid token: assigning or revoking doesn't break the device.
Because the user can rotate the token and so knows it, the **Revoke** dialog
has "also replace the token" — **on by default** — so a revoked login can't
keep updating the name. Disabling a login: its sessions end (goauth); same
question for the tokens it rotated → the user-disable path offers the same
"replace tokens of assigned names" (default on).

## Overlap: a zone grant and a name grant

- Union, never a conflict: the user can act on a record if **either** rule
  allows it. The row shows how ("via zone" / "assigned").
- A zone grant still does not show the admin's own records in that zone;
  a name grant is the explicit way to share one of them.
- Revoking one leaves the other in force. The Users page lists both.
- Deleting a zone (`GrantsDelZone`) also drops `ddns` name grants inside it.
- Deleting a ddns record or a managed vhost drops its name grants (same
  transaction). Deleting a login (`PurgeUser`) drops its name grants; the
  assigned records/hosts stay (they are not the user's).

## Audit lines (all through `Service.Audit`, actor = who did it)

```
name-grant-add  user=liakos kind=ddns  name=liakos.ddns.example.com
name-grant-add  user=liakos kind=proxy name=nas.internal.example.com
name-grant-del  user=liakos kind=ddns  name=liakos.ddns.example.com rotated=true
ddns-rotate     fqdn=liakos.ddns.example.com via=name-grant          (actor liakos)
vhost-disable   host=nas.internal.example.com via=name-grant         (actor liakos)
vhost-enable    host=nas.internal.example.com via=name-grant         (actor liakos)
name-grant-drop kind=ddns name=… reason=record-deleted|zone-deleted|user-deleted
```

## Transports

- Admin UI: Users → a login → **Access** (zones, DynDNS names, proxy hosts,
  each with Assign/Revoke); plus an **Assigned to** column with "Assign…" on
  the admin DynDNS and Proxy tables.
- CLI: `goddns user assign <login> ddns|proxy <name>`,
  `goddns user unassign <login> ddns|proxy <name> [-keep-token]`;
  `goddns user list` shows them as `ddns:<name>` / `proxy:<name>`.
- API `/api/v1`: `PUT|DELETE /api/v1/users/{user}/names/{kind}/{name}`
  (`?keep_token=1`); `/users` lists `ddns_names` and `proxy_hosts`.

## Found while reading (pre-existing, separate fix)

`store.Lookup` decides a user-owned token against goddns.db's **legacy
`users` table**, which goauth no longer writes (`UserAdd`/`SetActive` go to
auth.db). So: a login created after the goauth move that makes its own DDNS
record gets a token that is always refused (no row), and disabling a migrated
login in goauth does not stop its tokens (the legacy row still says enabled).
Live today it is latent: no user-owned records, no zone grants
(read-only check, 2026-12-07). Fix: Lookup returns the record; the server
asks the service (accounts + grants) whether its owner may still use it.
This should land before or with this feature.

## Questions for Chris (answered 2026-12-07: yes to all four)

1. Revoke → replace the token by default? **Yes.**
2. May a user disable/enable an assigned proxy host? **Yes.**
3. Should a user see the upstream address of its proxy host? **Yes.**
4. Several logins per name? **Yes.**
