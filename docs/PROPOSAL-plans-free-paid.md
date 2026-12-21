# Proposal: plans — free DynDNS and proxy on our names, paid custom domains and tunnels

Status: **draft 2026-12-21, for Chris's OK.** Section 5 revises a decision recorded
in BACKLOG.md ("Tunnels → NOT building a native `goddns tunnel`"), so it needs an
explicit OK and the revision written there (AGENTS.md §4.4).

## The ask (Chris, 2026-12-21)

- **Free:** a DynDNS name and a proxy host under names *we* choose
  (e.g. `<customer>.free.dyndns.example.net`), provisioned automatically on order.
- **Paid:** the customer's own domain (today's mydns product and the DynDNS
  wizard), and **tunnels**: a proxy host that reaches the customer either
  directly ("standalone": upstream = their address) or through a tunnel
  (SSH, and a native goddns tunnel).
- The billing system (MyCS, the `MyDns` extension) decides what each customer may
  do. ngm needs nothing for this: its own DynDNS stays part of its hosting accounts.

## What exists today

| | Today | Missing |
|---|---|---|
| Provisioning | `POST /api/v1/provision`: one login + one zone; `/provision/suspend` turns the whole login off | a login without a zone; limits; suspend of one feature |
| Limits | none: a `user` login adds unlimited DDNS names in the dynamic zones it holds, runs the wizard on each of its zones | per-login limits |
| DDNS on our names | only an admin makes a name in `ddns.myip.gr` and assigns it (name grant) | self-service names in operator-chosen zones |
| Proxy hosts | admin-only CRUD (`proxy.d/` fragments); a user may turn an assigned host off/on | customer-made hosts, with a restricted rule |
| Tunnels | one shared `tunnel` account, documented in the README; any key may bind any port | one tunnel per customer, bound to its own port |
| TLS | `hybrid`: file cert first (wildcards included), else on-demand ACME per allowlisted host | a wildcard for the free proxy domain |

## 1. Plans = per-login limits

A table in goddns.db (same shape and lifecycle as `zone_grants`):

```sql
CREATE TABLE IF NOT EXISTS login_limits (
    user        TEXT PRIMARY KEY,
    ddns_names  INTEGER NOT NULL DEFAULT 0, -- names in the free DDNS zones
    proxy_hosts INTEGER NOT NULL DEFAULT 0, -- customer-made proxy hosts (free + own domain)
    tunnels     INTEGER NOT NULL DEFAULT 0,
    dyn_zones   INTEGER NOT NULL DEFAULT 0, -- DynDNS wizard children (own domain)
    traffic_gb  INTEGER NOT NULL DEFAULT 0, -- proxy traffic a month; 0 = no cap
    suspended   TEXT    NOT NULL DEFAULT '',-- features turned off: "tunnels,proxy"
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT    NOT NULL
);
```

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

## 2. Free names in operator-chosen zones

```toml
[free]
ddns_zones    = ["free.dyndns.example.net"]  # dynamic zones the operator made
proxy_domains = ["free.proxy.example.net"]   # proxy hosts are <label>.<domain>
reserved      = ["www", "mail", "admin", "api", "ns1", "ns2", "ns3", "login", "secure"]
```

- The operator creates the free zones **once, by hand** (or with the wizard as
  admin). goddns only adds names in them by UPDATE, as in `ddns.myip.gr` today.
  No existing zone changes model (§1 of AGENTS.md holds).
- A user whose limit allows it picks a **label**; goddns makes `<label>.<zone>`.
  Labels: `a-z 0-9 -`, 3–32 characters, one label, not `reserved`, first come.
- **DDNS:** the record is owned by the user. `DDNSTokenAllowed` gains one case:
  owner enabled **and** the zone is in `ddns_zones` (instead of a zone grant).
- **Proxy host:** a `proxy.d/<label>.<domain>.conf` fragment, written through the
  service, plus a name grant (`kind = proxy`) to the user. The user edits only
  the fields of section 3.
- **Order flow:** provisioning makes the login and its limits; the customer picks
  the labels in the panel after single sign-on. Nothing is named at order time,
  so an order never fails on a taken label.

### Recommendation: a separate domain for the free names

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
made. It is issued by DNS-01 through the existing `_acme-challenge` setup.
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
link-local, CGNAT, multicast, and our own prefixes (`[free] deny_upstream`, the
AS216285 ranges). The check must be at dial time, not at save time: a DDNS name
the customer controls can point at `127.0.0.1` or a BMC a second later (DNS
rebinding). Without the guard, a free host pointed at `127.0.0.1:8245` or the
management network would reach inside.

**Own-domain hosts (paid):** a host under a zone the login holds. The cert comes
from on-demand ACME (the existing allowlist and failure backoff).

## 4. Traffic

`proxy_traffic` already counts per host. With `traffic_gb > 0`, the login's hosts
answer 503 for the rest of the month once the month's total passes it; raising
the limit reopens them at the next reload. Optional; the free plan probably
needs it.

## 5. Tunnels (both kinds)

One table for both kinds; a tunnel is a loopback port, and goddns sets the upstream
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

### 5b. Native `goddns tunnel`

```
goddns tunnel -server tunnel.example.net -token <t> -local 127.0.0.1:8080
```

- The client dials **out** over TLS on 443 (works where only 443 goes out),
  upgrades `/tunnel` on the proxy listener, authenticates with the token, and
  carries the visitors' connections as multiplexed streams.
- The proxy resolves the host's upstream to the live session instead of dialing
  a port. No session = 502 with a clear page.
- Cost: a stream multiplexer. Either a dependency (yamux) behind one adapter, or
  our own framing over the upgraded connection. This is the decision to revise
  in BACKLOG.
- Same table, limits, hosts and traffic as 5a.

## 6. API (`provision` scope, audited)

| Call | Change |
|---|---|
| `POST /api/v1/provision` | `domain` optional (a free plan has none); `limits` optional |
| `POST /api/v1/provision/limits` | new: `{login, client, limits}`, **absolute** values |
| `POST /api/v1/provision/suspend`, `/unsuspend` | `features` optional (`["tunnels","proxy"]`); omitted = the whole login, as today |

MyCS sends **the client's total**: one login serves every service of a client, so
a free plan plus a paid tunnel is one row with both numbers. goddns keeps no
per-service state.

## 7. MyCS side (`MyDns` extension)

- Product options: the limits above and "no domain" (the free product).
- Create sends the limits. **ChangePackage** calls `/provision/limits`.
  Suspend sends the features of that product only. Terminate recomputes the
  client's totals without that service.
- Totals = the sum over the client's active services on that goddns server.
- The free product: price 0, set up on order (no staff approval), with the
  anti-abuse that MyCS already has (captcha) and one free plan per client.
- The paid tunnel product: a normal product with its price and cycle.

## 8. Phases

1. `login_limits` + the provision API + MyCS product options (limits enforced on
   today's DDNS and wizard).
2. Free zones: DDNS names and customer proxy hosts (SSRF dialer, wildcard cert).
3. SSH tunnels (`AuthorizedKeysCommand`).
4. Native tunnel.
5. Traffic cap.

Each phase is its own PR, with code review. Phases 1–2 touch `service/records`
and `ddns`, so they also need the §4.3 confirmation that the invariants hold.

## Open questions

1. A separate registrable domain for the free names (recommended), or under `myip.gr`?
2. Free orders set up automatically? Which anti-abuse: captcha, one per client, email check?
3. The free plan's numbers: 1 DDNS name + 1 proxy host? A traffic cap?
4. Native tunnel: a dependency (yamux) or our own framing?
5. On terminating a free plan: delete its names after a grace period, or leave them to staff?
