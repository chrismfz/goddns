# Proposal: plans — free DynDNS and proxy on our names, paid custom domains and tunnels

Status: **draft 2026-12-21, for Chris's OK.** Decisions taken the same day:

| Question | Decision (Chris, 2026-12-21) |
|---|---|
| Free names under `myip.gr`? | No: a **separate domain**, which an admin **declares as shared** in goddns |
| Automatic setup of free orders? | Per product in MyCS (`products.autosetup`, already there), free or paid alike |
| What a free plan gives | **Limits per product**, set in MyCS: max DynDNS names, max proxy hosts, max tunnels, max own-domain DynDNS zones, max proxy traffic a month |
| Native tunnel | **Later, or never.** Not in this plan; the BACKLOG decision stands |
| Terminating a free plan | Its names, hosts and tunnels are **deleted** |

## The ask (Chris, 2026-12-21)

- **Free:** a DynDNS name and a proxy host under names *we* choose
  (e.g. `<customer>.free.dyndns.example.net`), provisioned automatically on order.
- **Paid:** the customer's own domain (today's mydns product and the DynDNS
  wizard), and **tunnels**: a proxy host that reaches the customer either
  directly ("standalone": upstream = their address) or through a tunnel
  (SSH; a native goddns tunnel is deferred, section 5b).
- The billing system (MyCS, the `MyDns` extension) decides what each customer may
  do. ngm needs nothing for this: its own DynDNS stays part of its hosting accounts.

## What exists today

| | Today | Missing |
|---|---|---|
| Provisioning | `POST /api/v1/provision`: one login + one zone; `/provision/suspend` turns the whole login off | a login without a zone; limits; suspend of one feature |
| Limits | none: a `user` login adds unlimited DDNS names in the dynamic zones it holds, runs the wizard on each of its zones | per-login limits |
| Terminate | MyCS's `MyDns` does nothing on goddns (staff task) | deleting what a terminated plan made |
| DDNS on our names | only an admin makes a name in `ddns.myip.gr` and assigns it (name grant) | self-service names in zones an admin declares shared |
| Proxy hosts | admin-only CRUD (`proxy.d/` fragments); a user may turn an assigned host off/on | customer-made hosts, with a restricted rule |
| Tunnels | one shared `tunnel` account, documented in the README; any key may bind any port | one tunnel per customer, bound to its own port |
| TLS | `hybrid`: file cert first (wildcards included), else on-demand ACME per allowlisted host | a wildcard for the free proxy domain |

## 1. Plans = per-login limits

A table in goddns.db (same shape and lifecycle as `zone_grants`):

```sql
CREATE TABLE IF NOT EXISTS login_limits (
    user        TEXT PRIMARY KEY COLLATE NOCASE,
    ddns_names  INTEGER NOT NULL, -- DynDNS names the login owns (any zone)
    proxy_hosts INTEGER NOT NULL, -- customer-made proxy hosts (shared + own domain)
    tunnels     INTEGER NOT NULL,
    dyn_zones   INTEGER NOT NULL, -- DynDNS wizard children (own domain)
    traffic_gb  INTEGER NOT NULL, -- proxy traffic a month (section 4)
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT    NOT NULL
);
```

Every value: a count, `0` = none, `-1` = unlimited. (Built in phase 1. The
feature suspend below adds a `suspended` column in phase 2.)

- **No row = today's behaviour** (a hand-made login keeps working as it does;
  it gets nothing in the free zones). A row is written only by provisioning or
  an admin. Admins have no limits.
- Checked only in the service layer, before a create: `DDNSAdd`, `DynSetup`,
  the new `FreeHostAdd` / `HostAdd`, `TunnelAdd`.
- **Lowering a limit deletes nothing.** New items are refused until the count is
  under the limit; the page says "3 of 1: remove 2 to add another". (KISS.)
- **Suspending a feature** (`suspended`) turns its items off without deleting
  them: tunnels stop being served, the login's proxy hosts answer like unknown
  hosts. DDNS names are never turned off by a feature suspend (the free gift
  stays when a paid tunnel goes unpaid).

## 2. Free names in shared zones and domains

The free names live under a **separate registrable domain** (decided), which an
admin **declares as shared** in goddns. The declaration is data in goddns.db,
not config, because goddns never rewrites `goddns.conf`:

```sql
CREATE TABLE IF NOT EXISTS shared_domains (
    name       TEXT NOT NULL,    -- a zone served here (ddns) or a domain (proxy)
    kind       TEXT NOT NULL CHECK (kind IN ('ddns','proxy')),
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (name, kind)
);
```

- Admin only: a "Shared" switch on the zone page and on the proxy page, plus
  `goddns shared add|del|list` and the admin API. Audited.
- **ddns:** the name must be a **dynamic** zone served here. The operator makes
  it once (by hand, or with the wizard as admin); goddns then only adds names in
  it by UPDATE, as in `ddns.myip.gr` today. No existing zone changes model
  (AGENTS.md §1 holds).
- **proxy:** a domain whose wildcard record (`*.<domain>`) points at the proxy.
  goddns checks that it answers before it accepts the declaration.
- Un-sharing is refused while names or hosts are still in it: they are deleted
  first, on purpose, by an admin.
- Reserved labels (`www`, `mail`, `admin`, `api`, `ns1`–`ns3`, `login`,
  `secure`, …) are a constant list in the code, with an optional `[shared]
  reserved` addition in the config.
- A user whose limit allows it picks a **label**; goddns makes `<label>.<zone>`.
  Labels: `a-z 0-9 -`, 3–32 characters, one label, not `reserved`, first come.
- **DDNS:** the record is owned by the user. `DDNSTokenAllowed` gains one case:
  owner enabled **and** the zone is shared for `ddns` (instead of a zone grant).
- **Proxy host:** a `proxy.d/<label>.<domain>.conf` fragment, written through the
  service, plus a name grant (`kind = proxy`) to the user. The user edits only
  the fields of section 3.
- **Order flow:** provisioning makes the login and its limits; the customer picks
  the labels in the panel after single sign-on. Nothing is named at order time,
  so an order never fails on a taken label.

### Why a separate domain (decided)

Not a subdomain of `myip.gr`, for three reasons:

1. **Reputation.** A phishing page on a free proxy host gets the registrable
   domain flagged (Safe Browsing, mail blocklists). That would be `myip.gr`:
   our site, our mail and every server's hostname.
2. **Cookies.** Customer sites under `.myip.gr` can set cookies for `myip.gr`.
3. **Let's Encrypt limits** (50 certificates a week per registered domain) would
   be shared with every `myip.gr` certificate.

A separate domain, submitted to the Public Suffix List, isolates all three.

### TLS for free proxy hosts

One wildcard certificate `*.free.proxy.example.net` as the **file cert**:
`hybrid` already serves a covering file cert first, so no per-host order is
made. A shared proxy domain without a wildcard cert is refused at declaration
(per-host ACME orders would hit the CA's limits). It is issued by DNS-01 through the existing `_acme-challenge` setup.
goddns' own ACME issues one host today, so either it learns to keep a wildcard,
or certbot on sdns keeps it. A wildcard covers one label: free hosts are always
exactly `<label>.<proxy_domain>`.

## 3. A customer's proxy host: what it may set

| Field | Free / own-domain host |
|---|---|
| upstream | **its own tunnel** (set by goddns, never typed) **or** standalone `http(s)://<host>:<port>`, where host is one of **its own DDNS names** or a public address |
| allow, basic_auth, rate_limit, disabled | yes |
| preserve_host, upstream_verify | yes |
| console_ports, bmc_compat, redirect | no (admin only) |

**The load-bearing part: an SSRF guard.** A customer upstream is dialed through
a guarded dialer that resolves **at dial time** and refuses loopback, private,
link-local, CGNAT, multicast, and our own prefixes (`[shared] deny_upstream`, the
AS216285 ranges). The check must be at dial time, not at save time: a DDNS name
the customer controls can point at `127.0.0.1` or a BMC a second later (DNS
rebinding). Without the guard, a free host pointed at `127.0.0.1:8245` or the
management network would reach inside.

**Own-domain hosts (paid):** a host under a zone the login holds. The cert comes
from on-demand ACME (the existing allowlist and failure backoff).

## 4. Traffic

`proxy_traffic` already counts per host. With `traffic_gb` other than -1, the login's hosts
answer 503 for the rest of the month once the month's total passes it; raising
the limit reopens them at the next reload. It is one of the product's limits in
MyCS, like the others (decided). The customer's page shows the month's total
against the limit.

## 5. Tunnels

SSH now (5a). The native tunnel (5b) is **deferred, maybe never** (decided): the
BACKLOG decision "not building a native `goddns tunnel`" stays as it is. The
table keeps a `kind` column so 5b can be added without a migration.

One table; a tunnel is a loopback port, and goddns sets the upstream
of the customer's proxy host to it.

```sql
CREATE TABLE IF NOT EXISTS tunnels (
    id         INTEGER PRIMARY KEY,
    user       TEXT NOT NULL,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('ssh','native')),
    port       INTEGER NOT NULL UNIQUE,  -- 127.0.0.1:<port>, from [tunnel] ports
    pubkey     TEXT,                     -- ssh
    token_hash TEXT,                     -- native, hashed like DDNS tokens
    disabled   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE (user, name)
);
```

```toml
[tunnel]
ports = "20000-29999"   # loopback range for tunnel ends
```

### 5a. SSH, one key per customer (no file written by goddns)

sshd asks goddns for the keys instead of reading a file:

```
# /etc/ssh/sshd_config.d/tunnel.conf (one-time setup on sdns, by the operator)
Match User tunnel
    AuthorizedKeysFile none
    AuthorizedKeysCommand /usr/bin/goddns tunnel-keys %u
    AuthorizedKeysCommandUser goddns
    AllowTcpForwarding remote
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
```

`goddns tunnel-keys` reads goddns.db read-only and prints, for each enabled tunnel:

```
restrict,port-forwarding,permitlisten="127.0.0.1:20417" ssh-ed25519 AAAA... tunnel-17
```

- `permitlisten` (OpenSSH 7.8+) binds each key to **its own port only**: the
  shared-port problem of today's setup goes away.
- The customer pastes their public key in the panel; goddns shows the `ssh -N -R`
  line and the systemd unit (as in the README).
- A disabled, suspended or deleted tunnel's key is no longer printed: the next
  connection is refused. A connection already open stays until it drops, but
  its proxy host stops answering at once.
- No root helper and no file write: the daemon only writes the DB, as today.
- Today's hand-added keys in `~tunnel/.ssh/authorized_keys` move to the table
  (with their ports) before `AuthorizedKeysFile none` is set.

### 5b. Native `goddns tunnel` (deferred, kept as a sketch)

```
goddns tunnel -server tunnel.example.net -token <t> -local 127.0.0.1:8080
```

- The client dials **out** over TLS on 443 (works where only 443 goes out),
  upgrades `/tunnel` on the proxy listener, authenticates with the token, and
  carries the visitors' connections as multiplexed streams.
- The proxy resolves the host's upstream to the live session instead of dialing
  a port. No session = 502 with a clear page.
- Cost: a stream multiplexer. Either a dependency (yamux) behind one adapter, or
  our own framing over the upgraded connection. Building it would revise the
  BACKLOG decision, with Chris's OK.
- Same table, limits, hosts and traffic as 5a.

## 6. API (`provision` scope, audited)

| Call | Change |
|---|---|
| `POST /api/v1/provision` | `domain` optional (a free plan has none); `limits` optional |
| `POST /api/v1/provision/limits` | new: `{login, client, limits}`, **absolute** values |
| `POST /api/v1/provision/suspend`, `/unsuspend` | `features` optional (`["tunnels","proxy"]`); omitted = the whole login, as today |
| `POST /api/v1/provision/purge` | new: `{login, client, kinds}` deletes the login's names in shared zones, its hosts in shared domains and its tunnels, for the kinds given. **Never a zone**, never a host or name outside the shared ones. Audited per item |

`purge` gives the `provision` scope its first delete. It is bounded to what a
plan made in shared zones and domains; an own-domain zone still stays with staff,
as today.

MyCS sends **the client's total**: one login serves every service of a client, so
a free plan plus a paid tunnel is one row with both numbers. goddns keeps no
per-service state.

## 7. MyCS side (`MyDns` extension)

- Product options: the limits of section 1 (max DynDNS names, proxy hosts,
  tunnels, own-domain DynDNS zones, traffic GB a month) and "no domain".
- Create sends the limits. **ChangePackage** calls `/provision/limits`.
  Suspend sends the features of that product only.
- **Terminate** recomputes the client's totals without that service and sends
  them. For every kind whose total becomes 0 it calls `/provision/purge`: the
  names, hosts and tunnels of that kind are deleted (decided). A kind whose
  total stays above 0 but under the count keeps its items; new ones are refused
  and staff get a task.
- Totals = the sum over the client's active services on that goddns server.
- Automatic setup is the product's own `autosetup` (order / payment / accept /
  never), the same for a free or a paid product (decided). Nothing new in MyCS
  for it.

## 8. Phases

1. **Built (2026-12-21):** `login_limits`, enforced on today's DDNS names and
   the wizard; `limits` on `/provision` (domain optional), `/provision/limits`;
   `goddns user limits`; the users page and the DynDNS page show them; the MyCS
   product options.
2. Shared zones and domains, in two PRs:
   - **2a (built 2026-12-21):** `shared_domains`, kind `ddns` (CLI `goddns
     shared`, the DynDNS page, `/api/v1/shared`); customers' names on shared
     zones (label rules, reserved names, the operator's names never taken);
     deleting one drops its A/AAAA from the zone; `/provision/purge` kind
     `ddns`. The reserved list is a constant (no `[shared] reserved` key yet).
   - **2b (built 2026-12-21):** customer proxy hosts (shared proxy domain
     and own zone; `guarded = true` fragments dialed through the SSRF guard,
     `proxy_guard_deny`; a shared proxy domain needs its wildcard pointing
     here and a wildcard cert_file), purge kind `proxy`, the proxy page form.
     No user-role proxy API yet (the page only).
   - **2c:** the feature suspend (a paid tunnel or proxy unpaid: those
     features off, the DynDNS gift kept).
3. Traffic cap.
4. SSH tunnels (`AuthorizedKeysCommand`).

The native tunnel is not in the plan.

Each phase is its own PR, with code review. Phases 1–2 touch `service/records`
and `ddns`, so they also need the §4.3 confirmation that the invariants hold.

## Open questions

1. Anti-abuse for products that set up on order with no payment (a free plan):
   captcha at checkout, one free plan per client, an email check? MyCS-side.
2. The shared domain itself: which name? (Registration, a wildcard cert, and a
   Public Suffix List submission.)
