# goddns

**Own your dynamic DNS — and the front door to everything behind it.**

goddns is a single static Go binary that turns a BIND server you already
run into a self-hosted DynDNS service, and optionally into a TLS reverse
proxy for all the things that could never have a proper hostname,
certificate, or access control on their own.

- **Dynamic DNS server**: one bearer token = one hostname. Clients hit an
  HTTPS endpoint (plain `curl`, or the DynDNS2 protocol every router and
  MikroTik already speaks) and goddns pushes a signed RFC 2136 / TSIG
  update straight into your zone. `nochg` semantics keep aggressive cron
  clients free.
- **TLS without the usual fight**: serve an existing certificate with
  automatic pickup on renewal, or let goddns issue and renew its own
  Let's Encrypt certs via **DNS-01 through the same BIND** — it never
  needs ports 80/443, so it coexists with any web stack on the box.
- **Reverse proxy mode** (optional): hostname-routed TLS front for
  internal services — iDRAC/BMC consoles, NAS UIs, home services on
  dynamic IPs — with per-host CIDR allowlists, HTTP Basic auth (bcrypt),
  per-IP rate limiting, access logging and websocket passthrough.
  Combined with SSH reverse tunnels, it exposes a whole home LAN with
  **zero open ports** at home.
- **Zone management on your BIND**: reads `named.conf` (includes and all)
  and shows every zone, its file, its update keys and a health check;
  per-zone live view over AXFR, versioned snapshots with diff and one-click
  rollback; record edits on dynamic **and** static zones (static files stay
  plain text you can still open in `vi`); create and delete whole zones in a
  managed include, each step checked by `named-checkzone`/`named-checkconf`
  and rolled back on failure.
- **Users, roles and an API**: admins do everything; users manage only the
  zones an admin granted them (records, history, their DDNS tokens). A
  scoped bearer-token **machine API** (`/api/v1`) covers zones, records, DDNS
  and proxy for scripts, CI and provisioning systems — with lockout and rate
  limits, and every change audited with who made it and how.
- **Operations-friendly**: flat TOML config, hot-reloaded while running
  (poll + SIGHUP, no restarts); pure Go (no cgo); .deb/.rpm packaging;
  hardened systemd unit running unprivileged; runs on its own port
  (default **:8245**, the historical DynDNS update port) so it drops onto
  any server without touching the existing web stack.

<p align="center">
  <img src="docs/screenshots/dashboard.png" width="32%" alt="Dashboard: DDNS records, proxy hosts and proxy traffic">
  <img src="docs/screenshots/zones.png" width="32%" alt="Zones: every zone BIND serves, with create/delete for managed zones">
  <img src="docs/screenshots/users.png" width="32%" alt="Users: roles and per-zone grants">
</p>
<p align="center"><sub>Dashboard · zones · users (demo data, addresses blurred)</sub></p>

> **New here? Start with [QUICKSTART.md](QUICKSTART.md)** — your own DynDNS
> from zero in ~10 minutes, self-issued TLS included, no certbot needed.

| You want to… | Read |
|---|---|
| Stand up your own DynDNS from zero | [QUICKSTART.md](QUICKSTART.md) |
| Set up the recommended zone layout | [Dedicated delegated zone](#setup-recommended-a-dedicated-delegated-ddns-zone) |
| Create hostnames & tokens | [Manage records](#manage-records) |
| Point routers / MikroTik / cron at it | [Client usage](#client-usage) |
| Serve an existing cert, or self-issue via DNS-01 | [TLS](#tls) |
| Put TLS + auth in front of internal consoles (iDRAC, NAS…) | [Reverse proxy mode](#reverse-proxy-mode-optional) |
| Expose a home service on a dynamic IP | [DDNS + proxy together](#ddns--proxy-together-a-home-service-on-a-dynamic-ip) |
| Expose a whole LAN with zero open ports | [SSH reverse tunnels](#zero-open-ports-ssh-reverse-tunnels-the-whole-lan-not-just-one-box) |
| Manage records from a web dashboard | [Admin web UI](#admin-web-ui-optional) |
| Give a customer or colleague their own zones | [Users and roles](#users-and-roles) |
| See every zone BIND serves, its history, roll back | [Zones](#zones-read-only-bind-introspection) |
| Edit records in any zone (dynamic or static) | [Editing records](#editing-records-goddns-record) |
| Create or delete a whole zone | [Creating and deleting zones](#creating-and-deleting-zones) |
| Run it behind nginx/Caddy/your own proxy | [`tls_mode = "none"`](#behind-your-own-reverse-proxy-tls_mode--none) |
| Automate it (scripts, CI, a provisioning system) | [Machine API](#machine-api-apiv1) |
| Build .deb/.rpm packages | [Build & packaging](#build--packaging-cfm-style-workflow) |
| Something broke | [Troubleshooting](#troubleshooting) |

## Three ways to run it

1. **Just DDNS** — delegate a small zone (`ddns.example.com`), hand out
   tokens, point your routers at it. Your main zone stays static and
   untouched.
2. **Just the proxy** — one wildcard record (`*.internal.example.com`)
   pointing at goddns, one `[proxy]` block per internal service: real
   hostnames + real certs + auth in front of devices that deserve none of
   the trust they usually get.
3. **Both together** — a proxy rule's upstream can be one of your own DDNS
   names: `monitor.internal.example.com` → `chris.ddns.example.com:8443`
   follows your home IP wherever it moves, with zero propagation delay.

## Security model

The trust boundary is in **BIND**, not in this program. The TSIG key used by
goddns is granted rights via `update-policy` — typically over a small
dedicated zone (`ddns.example.com`), or over an explicit list of names.
A leaked token (or a compromised goddns) can at worst flap the IP of the
records inside that grant; it can never rewrite NS, MX, your main zone's
apex, or any other name.

Tokens are 256-bit random values; only their SHA-256 hash is stored in SQLite.
TSIG secrets are supplied via the systemd `EnvironmentFile`
(`/etc/goddns/goddns.env`, root-only), not the config file.

### TSIG keyring + rotation (`tsig_keys_file`)

Instead of keeping the TSIG secret in two places (named's key file *and*
goddns's env), point goddns at a single **goddns-owned key file** that named
also includes. It is the one source of truth, holds one or more keys, and
goddns can **rotate** a key in it with one command:

    # a goddns-owned key file, readable by named, writable by goddns:
    tsig-keygen -a hmac-sha256 ddns-update | sudo tee /etc/goddns/tsig.keys
    sudo chown goddns:named /etc/goddns/tsig.keys && sudo chmod 0640 /etc/goddns/tsig.keys
    sudo chmod 0751 /etc/goddns          # let the `named` user traverse to the one file
                                         # (0751 = search only; goddns.conf/env stay unreadable)

    # named.conf, once:
    include "/etc/goddns/tsig.keys";

    # goddns.conf — replaces tsig_secret / GODDNS_TSIG_SECRET:
    tsig_keys_file = "/etc/goddns/tsig.keys"
    tsig_name      = "ddns-update"

Then rotation is one keystroke. It is transactional — on any failure it rolls
the file back to the previous secret, so named, the file and the daemon stay
consistent (other keys in the file are untouched):

    sudo goddns rotate-key            # rotates tsig_name; `rotate-key <name>` for another
    # -> new secret -> rndc reconfig -> self-test -> reload goddns

The self-test sends a TSIG-signed query to a zone BIND actually serves and
requires a verified signed answer, so it can't pass on a stray/unsigned reply.
The command reloads the daemon (and it also watches the key file as a fallback),
so the new secret is live without a restart. The legacy `tsig_secret`/env path
still works when `tsig_keys_file` is unset.

## Build & packaging (cfm-style workflow)

    make help               # self-documenting target list
    make setup              # first-time: go mod tidy
    make build              # CGO_ENABLED=0 static binary -> ./bin/goddns
    make test               # unit tests (incl. in-process TSIG UPDATE server)
    make deb                # -> build/deb/goddns_YYYY.MM.DD-HHMMSS-1_amd64.deb
    make rpm                # -> packaging/rpm/RPMS/x86_64/goddns-*.rpm
    make sync               # rsync latest deb+rpm to repo.nixpal.com
    make release            # deb+rpm+checksums -> GitHub release (gh)

Date-based versioning, fakeroot/dpkg-deb and rpmbuild staging, remote repo
sync and `gh` release flow are all cloned from the cfm Makefile. Pure-Go
SQLite (modernc.org/sqlite) — no cgo, no libc dependency.

## Setup (recommended): a dedicated delegated DDNS zone

The recommended layout is to delegate a child zone (e.g. `ddns.myip.gr`)
and let goddns own it, instead of making your main zone dynamic:

- **`myip.gr` stays a normal static zone** — no journal, no
  `rndc freeze/thaw` dance, hand-edit as always.
- **One `wildcard` grant covers every future hostname**: adding
  `chris.ddns.myip.gr` is just `goddns token add` — no named.conf edit,
  no reload, ever.
- **Blast radius**: the TSIG key physically cannot touch anything outside
  `*.ddns.myip.gr`.

Steps on the BIND host (e.g. sdns):

1. Dedicated TSIG key (do NOT reuse the certbot rfc2136 key), then
   `include "/etc/named/ddns.key";` in `named.conf`:

       tsig-keygen -a hmac-sha256 ddns-update | sudo tee -a /etc/named/ddns.key

2. New zone in `named.conf` — the file MUST live under `/var/named/dynamic/`
   so named can create the journal next to it (see Troubleshooting):

       zone "ddns.myip.gr" {
           type master;
           file "dynamic/ddns.myip.gr.hosts";
           update-policy {
               grant ddns-update. wildcard *.ddns.myip.gr. A AAAA;
           };
       };

3. Zone file: copy `configs/ddns-zone.example` (shipped at
   `/usr/share/goddns/configs/ddns-zone.example`) to
   `/var/named/dynamic/ddns.myip.gr.hosts` and adjust the SOA/NS names.

4. Delegate it from the parent — one-time, static edit in `myip.gr.hosts`:

       ddns    IN NS   sdns.myip.gr.

5. Load it:

       named-checkconf -z /etc/named.conf && rndc reconfig

6. Install the goddns .deb/.rpm — it creates the `goddns` user,
   `/etc/goddns` (0751 root:goddns — traverse-only for `named` to reach an
   included key file; files inside stay unreadable) and `/var/lib/goddns`.
   Put the TSIG secret in the env file:

       printf 'GODDNS_TSIG_SECRET=%s\n' "<base64 from ddns.key>" \
           | sudo tee /etc/goddns/goddns.env      # already chmod 0600

7. Edit `/etc/goddns/goddns.conf` (TLS — see below) and:

       sudo systemctl enable --now goddns

8. From now on, a new hostname is ONLY this — no BIND changes:

       goddns token add -fqdn chris.ddns.myip.gr -zone ddns.myip.gr -ttl 60
       goddns token add -fqdn vpn.ddns.myip.gr   -zone ddns.myip.gr -ttl 60

## Edge case: per-name grants in an existing zone

If you'd rather keep DDNS names directly in the main zone (an explicit
allowlist, no delegation), grant the key each name individually — see the
commented variant in `configs/named-update-policy.example`:

       zone "myip.gr" {
           ...
           update-policy {
               grant ddns-update. name chrisdns.myip.gr. A AAAA;
               grant ddns-update. name vpn.myip.gr.      A AAAA;
           };
       };

Trade-offs: every new hostname needs a named.conf edit + `rndc reconfig`,
and the zone becomes journal-managed — hand-edit afterwards only via
`rndc freeze myip.gr` / edit / `rndc thaw myip.gr`. The zone file must
also move under `/var/named/dynamic/` (journal, see Troubleshooting).

## TLS

Three modes, chosen with `tls_mode` (plus `none`, for running behind your own
TLS-terminating reverse proxy — see below):

- **`files`** (default): point `cert_file`/`key_file` at an existing cert,
  e.g. the wildcard you already distribute via rrsync, or a certbot live
  pair. goddns re-checks the file at every TLS handshake and hot-reloads it
  when certbot renews — **no restart, no reload needed**.

- **`acme`**: goddns issues and renews its own Let's Encrypt certificate
  using the **DNS-01** challenge — it writes the `_acme-challenge` TXT
  record through the same BIND over RFC2136/TSIG. It never needs port
  80/443, so it works on any server (including cPanel boxes where those
  ports are taken). Renewals happen in the background and are served from
  memory — again no restart. Grant the TXT right to a dedicated key
  (`acme_tsig_name`) as shown in `configs/named-update-policy.example`,
  and test with the staging CA first (`acme_ca`).

- **`hybrid`**: serve the file cert whenever it **covers** the requested
  SNI and is in date; for any name it doesn't (a proxy host outside your
  wildcard) or if the file is expired/unreadable, fall back to **ACME
  on-demand** (lazily, on the first handshake for that name; then renewed
  automatically). This is "files with an ACME safety net": your wildcard
  handles the common case at zero cost, the occasional extra hostname
  self-issues, and a bad/expired file no longer takes TLS down. Set **both**
  the `cert_file`/`key_file` pair and the `acme_*` block. On-demand issuance
  is **gated** to names goddns already knows — proxy hosts, `acme_domain`,
  the admin host and `public_host` (refreshed on every reload) — so a random
  SNI hitting the public `:443` can never trigger Let's Encrypt orders (a
  rate-limit DoS). Which challenge a name gets:
  - names the file cert covers (its SANs, wildcards included, in date or
    not) and `acme_domain`: **DNS-01** through the local BIND, as before;
  - every other listed name — a customer's parked domain, a proxy host in a
    zone goddns can't write: **TLS-ALPN-01**, answered by the proxy listener
    itself. The name only needs an A / AAAA record to this server and the
    listener reachable on port 443 (the CA always connects there); nothing
    else in DNS. The first visit after it points here issues the cert. If
    that fails, DNS-01 is still tried after it (a zone with an
    `acme-update` grant keeps working without 443).

  A failed issuance backs the name off (10 minutes, doubling to 6 hours;
  the file cert is served meanwhile), so a listed name that doesn't point
  here yet can't burn Let's Encrypt's rate limits handshake after handshake.
  Any config reload (saving a host in the UI) clears the backoffs; the proxy
  page shows the next try.

  The proxy page shows each host's certificate (ours / Let's Encrypt with its
  challenge / waiting).

### Edge case: one shared certbot wildcard for everything (files mode)

If you maintain a certbot wildcard you also distribute to other machines,
you can keep it as the single cert for goddns **and** the proxy names —
but remember: **wildcards match ONE label**. `*.myip.gr` covers
`sdns.myip.gr` but NOT `ha.internal.myip.gr`, so the browser will warn
until the cert also carries `*.internal.myip.gr`. Two steps, once:

1. Grant the certbot key the extra challenge name in the zone's
   `update-policy` (then `rndc reconfig`):

       grant acme-key name _acme-challenge.internal.myip.gr. TXT;

2. Expand the existing lineage — same files, one more SAN, nothing changes
   for whoever else consumes the wildcard:

       certbot certonly --cert-name myip.gr --dns-rfc2136 \
         --dns-rfc2136-credentials /etc/letsencrypt/rfc2136.ini \
         -d "myip.gr" -d "*.myip.gr" -d "*.internal.myip.gr" --expand

The deploy hook (`certbot-deploy-goddns.sh`) re-mirrors the pair to
`/etc/goddns/certs/` and goddns hot-reloads it at the next handshake — no
restarts anywhere. Verify with:

    openssl x509 -in /etc/goddns/certs/fullchain.pem -noout -ext subjectAltName

Note there is no "fallback to ACME" in files mode: the configured pair is
served for every SNI, matching or not. If you want the wildcard for the
common case **and** automatic per-host issuance for names it doesn't cover,
use `tls_mode = "hybrid"` (above); pure per-host issuance is what
`tls_mode = "acme"` does.

### Behind your own reverse proxy (`tls_mode = "none"`)

If nginx/Caddy/HAProxy already terminates TLS for you, goddns can serve the
DDNS endpoint as **plain HTTP** to it:

    tls_mode = "none"
    listen   = "unix:/run/goddns-serve/goddns.sock"   # or "127.0.0.1:8245"

- **The token is in the URL**, so plain HTTP is only allowed where the network
  can't reach it: a **unix socket** (absolute path) or a **loopback IP**
  (`127.0.0.1`, `[::1]` — not a name like `localhost`, which could resolve
  elsewhere). `":8245"` or a public address is refused at config load.
- The packaged unit creates `/run/goddns-serve` for the socket. The socket is
  `0666` so the proxy can connect — no wider than plain HTTP on loopback, and
  every update still needs its token.
- **The client's IP comes from the proxy's `X-Forwarded-For`** (the rightmost
  entry not in `trusted_proxies`), so make the proxy set it. With
  `tls_mode = "none"` the connection peer is the proxy by definition and is
  trusted without listing it; a client can always name its IP with `?myip=`
  anyway. Without `X-Forwarded-For` and without `?myip=` the answer is
  `badip` — never the proxy's own address, so a proxy missing the header
  can't point every record at 127.0.0.1.
- A socket another goddns is still serving is refused ("in use"), not
  replaced. `cert_file`/`acme_*` settings do nothing in this mode; goddns
  warns at startup if they are set.
- It can't be combined with `proxy_enabled`: the built-in proxy and the admin
  UI are TLS-only.

nginx example:

    location /update/   { proxy_pass http://unix:/run/goddns-serve/goddns.sock;
                          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; }
    location /nic/update { proxy_pass http://unix:/run/goddns-serve/goddns.sock;
                          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; }

## Admin web UI (optional)

A built-in dashboard, served as a vhost on the proxy listener (so it shares
the same TLS and port — no extra listener, no port games):

    public_host = "dns.example.com"

    [admin]
    enabled = true
    allow   = ["192.0.2.0/24"]          # optional, recommended

That's it: with no `host` the UI answers on `public_host`
(`https://dns.example.com/` on `proxy_listen`, next to the DDNS endpoint on
`listen` — same name, same cert). Set `host = "admin.example.com"` to put it on
a name of its own instead, and `hosts = ["dns.example.com", ...]` to answer on
more names too (each needs a DNS record here and a certificate that covers it;
a login is per name, since the session cookie is). Create the first login with
`goddns user add chris -role admin` (see *Users and roles*).

**Use a separate `host` when other web apps share `public_host`.** Browsers
scope cookies by host name, not port, so the admin session cookie served on
`https://dns.example.com/` is also sent to every other HTTPS service on that
name (a Webmin on `:10000`, for example), and those count as same-site.
A dedicated name such as `admin.example.com` keeps the cookie to the admin
alone; `serve` logs a note at startup when the admin shares `public_host`.

It shows the DDNS records (last IP / last seen), the proxy table, a
**per-host traffic panel** (live active connections, request count, bytes
in/out and a 2xx/3xx/4xx/5xx breakdown — including blocked/forbidden hits, so
attack traffic is visible — and bandwidth from long-lived BMC/console sessions
too), and a tail of the logs, and lets you **add / rotate / delete DDNS
tokens**. The dashboard traffic counters are in-memory and cumulative since
start; the **traffic** page keeps **history that survives restarts** — per-month
totals (last 12 months) and per-day rows (last 30), flushed from the live
counters to SQLite every ~60s and pruned after ~400 days. Each record
has a **help** link with ready copy-paste client snippets (curl, cron,
MikroTik, router DynDNS2) for that hostname — set `public_host` so they're
filled in with your server name and port. Tokens are stored hashed and
**can't be shown again**; if one is lost, **rotate** mints a fresh token (the
old one stops working) and shows it once with the snippets filled in. The same
is available on the CLI: `goddns token rotate -fqdn home.ddns.myip.gr`.

**Proxy vhosts** are editable too: a goddns-managed `proxy.d/<host>.conf`
fragment gets `edit` / `del` buttons and there's an "add vhost" form (a vhost
defined in `goddns.conf` by hand is marked `conf` and stays read-only). For
`basic_auth` you can just type a username + password in the vhost form and
goddns bcrypts it for you — no console trip. The same hashing is on a dedicated
**password** page (the in-UI `goddns passwd`): type a user + password, get a
`user:bcrypt` line for a vhost's or the admin's `basic_auth` gate (goddns
never rewrites your `goddns.conf` — the page just mints the hash). A persistent top nav (dashboard · zones · logs · traffic · users · hash ·
account) is on every page, with a per-page sub-bar for context.

### Users and roles

Logins live in **[goauth](https://github.com/chrismfz/goauth)** — the auth
library cfm and argus use: argon2id password hashes, server-side sessions,
login rate limiting, an auth audit log, and second factors (TOTP, recovery
codes, passkeys). Its files sit next to goddns.db: `auth.db` (logins),
`sessions.db` and `mfa.key` (the key TOTP secrets are encrypted with — **back
it up** with auth.db, or enrolled authenticators stop working). goddns keeps
its own model on top, by login name, in goddns.db: the role, zone grants,
DDNS records and API tokens. Manage logins from the **users** page or the CLI:

      goddns user add chris -role admin       # password prompted (or one line on stdin)
      goddns user add alice                   # -role user is the default
      goddns user list
      goddns user role alice admin
      goddns user passwd alice
      goddns user disable alice   /   goddns user enable alice
      goddns user grant alice example.com     # alice may manage example.com
      goddns user revoke alice example.com
      goddns user del alice

Two roles: an **admin** can do everything; a **user** manages only the zones
granted to it — the zone view and history, record add/del, restore, and its
own DDNS tokens in those zones — plus their own password on the **account**
page. Nothing server-wide (proxy, logs, traffic, users, TSIG keys, file paths)
and every other page answers 403. A grant is **one zone, not its subzones**: if
`sub.example.com` is its own zone here, it needs its own grant, and a user's
edit through `example.com` can't write names that belong to it (an admin still
can, for the parent-side delegation NS/DS and glue). A grant must name a zone
named.conf serves; revoking takes effect on the next request.

A user's DDNS tokens belong to it: it never sees or touches an admin's tokens,
even in a granted zone. Its tokens work only while it is enabled and still
holds the zone — revoking the grant or disabling the user stops them at once
(re-granting restores them), and deleting the user deletes them. Role and grants are enforced in the service layer, so the UI, the
CLI and the coming API can't diverge.

A DDNS hostname must now be inside its zone (an out-of-zone token could never
update anything), and a user's hostname must belong to the granted zone
itself, not to a more specific zone.

Changing a user's password, or disabling or deleting them, ends their sessions
at once; a role change applies on their next request. goddns refuses to
demote, disable or delete the **last admin** that can log in (and you can't do
it to yourself), so the UI can't lock everyone out. At startup goddns warns
when no admin can log in at all. `goddns user mfa-reset <name>` (or **reset
MFA** on the users page) removes a login's second factors — the way back for
someone who lost their phone.

**Two-factor sign-in (TOTP).** On the **account** page any login can set up
an authenticator app: scan the QR code (Google Authenticator, Aegis,
1Password, ...), confirm one code, and save the recovery codes shown once.
From then on the login form takes the 6-digit code together with the
password, in one step (or a recovery code, each usable once) — so a wrong
password and a right one with a wrong code get the **same** answer, and
guessing passwords learns nothing without the phone. Every change there re-checks the password.
**Admins must have it** (`[admin] require_mfa`, on by default): an admin
without an authenticator is sent to the account page to set one up and can't
reach anything else until it does, and can't turn it off again — if a phone is
lost, use a recovery code, or another admin resets it (**reset MFA** on the
users page, or `goddns user mfa-reset <name>`). `require_mfa = false` opts
out. (Passkeys are not offered yet: goauth can store them, but can't yet let a
TOTP login use one to sign in.)

**Upgrading from a version before goauth:** on its first start goddns moves
the logins of goddns.db's old `users` table into goauth, once — argon2id ones
keep their password; a bcrypt one (imported from goddns.conf and never used
since) can't be verified by goauth, so it arrives without a usable password
and the log says so: set one with `goddns user passwd <name>`. The old table
is left as it was, so the previous version still works on a rollback (without
the changes made since). goddns.conf `[admin] users` is no longer read; serve
warns while the line is still there.

**It can rewrite DNS, so it is gated in depth** — a custom port would be
security theatre; layered auth is the real control:

1. **`allow`** — client CIDRs. A genuine packet filter, not obscurity.
2. **`basic_auth`** (optional) — an outer HTTP Basic gate so scanners never
   reach the login form. bcrypt only.
3. **login session** — a goauth login (see Users and roles): a server-side
   session behind a `__Host-sid` cookie (Secure, HttpOnly, `SameSite=Strict`),
   CSRF tokens on every mutating form, and a JSON login that refuses a
   cross-site form or Origin.

So a single auth bug isn't game over, and every mutation is written to the
event log as an `admin-audit` line (and goauth logs every login attempt in
auth.db). The login is **rate-limited** per client IP and per username by
goauth, and the second-factor step has its own tighter limit. The login page
is the only one that runs JavaScript — one small script from this server
(CSP `script-src 'self'` there, no scripts anywhere else). The CSRF key is
auto-created at `/var/lib/goddns/admin.secret` (or set `GODDNS_ADMIN_SECRET`,
min 16 bytes). `allow`/`basic_auth` hot-reload; enabling or moving the vhost
needs a restart.

For an **internet-facing** admin host, set a restrictive `allow` and/or
`basic_auth` (goddns logs a warning at startup if both are empty) — the
login throttle protects the form, but a CIDR/Basic gate keeps unauthenticated
traffic away from it entirely.

DNS for the admin name is just a static record at your goddns host — e.g.
`admin.internal.myip.gr` already covered by the `*.internal` wildcard, or a
plain `admin IN A <goddns-ip>`. Keep it on your LAN/VPN where you can.

## Machine API (`/api/v1`)

A JSON API on the DDNS listener (`:8245`, or behind your proxy with
`tls_mode = "none"`) — and, with the admin UI on, also on the HTTPS listener
(443) for the admin UI's names (`https://<admin host>/api/v1/…`), ahead of the
UI's own gates. The DDNS update URLs (`/nic/update`, `/update/…`) answer there
too, so curl, routers and billing systems need no `:8245`. The plain-HTTP
listener refuses all of these (403, HTTPS only). Over the same service layer
as the admin UI: the same
role and zone-grant rules, the same `admin-audit` lines (with `auth=api:<token>`).

**Tokens** belong to a login and act as it — never with more than its role
and zones — narrowed by **scopes**:

| scope | allows | roles |
|---|---|---|
| `zones:read` | list zones, records, history | user, admin |
| `records:write` | add / delete records, restore a snapshot | user, admin |
| `ddns:read` / `ddns:write` | list / add, rotate, delete DDNS records | user, admin |
| `proxy:read` / `proxy:write` | list / set, remove proxy vhosts | admin |
| `users:admin` | list users, grant / revoke zones | admin |
| `zones:admin` | create / delete managed zones | admin |

Create one on the **account** page (your own) or on the console:

    goddns apitoken add ci -user alice -scopes zones:read,records:write -allow 203.0.113.0/24 -expires 90
    goddns apitoken list
    goddns apitoken revoke <id>

Send it as a header, never in a URL: `Authorization: Bearer gdapi_…`. Only
its hash is stored; it can carry source CIDRs and an expiry; it stops at
once when it is revoked, expires, or its login is disabled, deleted or loses
the zone. An API token can't mint further tokens. Failed authentications lock
a source (an IPv4 address or an IPv6 /64) out for 5 minutes after 10, and
each token is limited to 10 requests/s (burst 20) — and to 1/s (burst 3) on
the endpoints that transfer or write a zone (`GET /zones/{zone}`, records,
restore). A login holds at most 25 tokens.

| method & path | body | scope |
|---|---|---|
| `GET /api/v1/me` | | any |
| `GET /api/v1/zones` | | `zones:read` |
| `GET /api/v1/zones/{zone}` | | `zones:read` |
| `GET /api/v1/zones/{zone}/history` | | `zones:read` |
| `POST /api/v1/zones` | `{"zone":"example.org","ns":["ns1.example.com"],"assign_to":"alice","dry_run":true}` | `zones:admin` |
| `DELETE /api/v1/zones/{zone}[?dry_run=1]` | (managed zones only) | `zones:admin` |
| `POST /api/v1/zones/{zone}/records` | `{"action":"add\|del","rr":"www 300 IN A 192.0.2.1","dry_run":true}` | `records:write` |
| `POST /api/v1/zones/{zone}/restore` | `{"id":42,"dry_run":true}` | `records:write` |
| `GET /api/v1/ddns` | | `ddns:read` |
| `POST /api/v1/ddns` | `{"fqdn":"home","zone":"ddns.example.com","ttl":60}` → the update token, once | `ddns:write` |
| `POST /api/v1/ddns/{fqdn}/rotate` | | `ddns:write` |
| `DELETE /api/v1/ddns/{fqdn}` | | `ddns:write` |
| `GET /api/v1/vhosts` | | `proxy:read` |
| `PUT /api/v1/vhosts/{host}[?dry_run=1]` | the vhost rule (`upstream` or `redirect` + `redirect_code` / `keep_path`, `allow`, …; without `disabled` a host keeps its current state) | `proxy:write` |
| `DELETE /api/v1/vhosts/{host}[?dry_run=1]` | | `proxy:write` |
| `GET /api/v1/users` | | `users:admin` |
| `PUT` / `DELETE /api/v1/users/{user}/zones/{zone}` | | `users:admin` |
| `POST /api/v1/provision` `{login,password,client,domain?,limits?}` | a billing system's order (WHMCS, see `whmcs/`; MyCS): the client's login once, then a zone given to it when `domain` is set, and the login's limits when `limits` is given; 201 a login or zone made, 200 otherwise (a retry, limits only), 409 someone else's login/zone — only ever adds | `provision` |
| `POST /api/v1/sso` `{login,client}` | a one-time sign-on link (`/sso?t=…` on the admin UI's host, 60 s, once) for a billing client's own user-role login; never an admin | `provision` |
| `POST /api/v1/provision/suspend` · `/unsuspend` `{login,client}` | a billing system's suspended (or reactivated) service: that client's own user-role login off (sessions end, no panel, API or DynDNS updates) or on; its zones keep answering. 200 `{changed}` (false: already so), 409 someone else's login | `provision` |
| `POST /api/v1/provision/limits` `{login,client,limits}` | a billing system's change of plan: that client's own login's limits, absolute (the client's total over its products). 200 `{changed}`, 409 someone else's login | `provision` |
| `POST /api/v1/provision/purge` `{login,client,kinds}` | a billing system's terminated plan: what that client's own login made on shared domains, of the kinds given (`ddns`: its DynDNS names on shared zones — their A/AAAA leave the zone, then the names and tokens). Never a zone, never a name in a zone the login holds. 200 `{deleted}`, 409 someone else's login | `provision` |
| `GET /api/v1/shared` · `PUT` / `DELETE /api/v1/shared/{kind}/{name}` | the shared domains: `ddns` = a dynamic zone where customers whose plan gives DynDNS names make `<name>.<zone>` themselves; `proxy` = a domain whose wildcard points here and the cert_file covers, where they make proxy hosts. `DELETE` is refused while customers' names or hosts are in it | `zones:admin` |

`limits` is `{"ddns_names","proxy_hosts","tunnels","dyn_zones","traffic_gb"}`,
every key required: a count, `0` = none, `-1` = unlimited (traffic: GB of proxy
traffic a month). A user-role login with limits may own at most `ddns_names`
DynDNS names and run the DynDNS wizard on at most `dyn_zones` of its zones;
lowering a limit deletes nothing, it only refuses new ones. Admins, and what an
admin makes for a user, are never limited; a login without limits has none.
Proxy hosts, tunnels and traffic are kept for the features that will count them
(`docs/PROPOSAL-plans-free-paid.md`). `goddns user limits <login>` shows or sets
them from the console.

A zone an admin declares **shared** for DynDNS (`goddns shared add ddns <zone>`,
the DynDNS page, or the API; a dynamic zone served here) is open to every
user login whose plan gives DynDNS names: it makes `<name>.<zone>` itself,
without holding the zone. A name is one label of 3-32 `a-z 0-9 -`; reserved
names (`www`, `mail`, `admin`, `ns1`, …), names another customer has and names
already in the zone (the operator's own) are refused. The names count toward
the login's `ddns_names`; deleting one (or a purge) also removes its A/AAAA
from the zone, so it stops answering before someone else takes it.

**Customers' proxy hosts.** A user login whose plan gives `proxy_hosts` makes
its own hosts on its proxy page: `<name>.<domain>` on a domain shared for
proxy (`goddns shared add proxy <domain>`: its wildcard must point here and the
cert_file must cover it, so no host orders a certificate of its own), or a name
in a zone it holds. It sets only where the host goes (one of its DynDNS names
or a public IP), who may open it (IP ranges, one login) and the Host header; never
console ports, BMC mode or a redirect. Its fragment carries `guarded = true`:
the proxy dials its upstream only at public addresses — never loopback,
private, CGNAT, link-local, this server's own addresses (interfaces and
`public_host`) or `proxy_guard_deny` — checked against the address
actually dialed, at every dial (a DynDNS name can point anywhere a second
later). An admin's edit keeps a customer host guarded. A purge (`kinds:
["proxy"]`) or deleting the login removes its hosts on shared domains; hosts
in its own zones stay with staff.

`dry_run` returns the diff without changing anything. Errors are
`{"error":"…"}` with 400 (bad request), 401 (token), 403 (scope, role or
zone), 429 (lockout / rate) or 500 (the operation itself failed — the detail
is in the server log, and in the response for an admin token).

    curl -H "Authorization: Bearer $TOKEN" https://sdns.example.com:8245/api/v1/zones
    curl -H "Authorization: Bearer $TOKEN" -d '{"action":"add","rr":"www 300 IN A 192.0.2.1","dry_run":true}' \
         https://sdns.example.com:8245/api/v1/zones/example.com/records

## Creating and deleting zones

An admin can create a new zone and hand it to a user — from the **zones**
page, the console, or the API:

    goddns zone create example.org -ns sdns.example.com,ns2.example.com -assign alice
    goddns zone delete example.org

**Reverse zones**: give the prefix instead of the name and goddns works the
name out — `192.0.2.0/24` → `2.0.192.in-addr.arpa`, `2001:db8:1::/48` →
`1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa` (the same in the UI's "new zone" box):

    goddns zone create 192.0.2.0/24

A prefix between zone boundaries (IPv4: /8, /16, /24; IPv6: every 4 bits)
needs several zones — a /22 is four /24 zones — and goddns lists them for you
to create one by one. An IPv4 prefix longer than /24 has no zone of its own:
that is RFC 2317 delegation by whoever holds the /24 — if a block was
delegated to you, create the zone by the name its holder used (commonly
`64-26.2.0.192.in-addr.arpa` for 192.0.2.64/26).

**goddns never edits named.conf.** Its zones live in **one managed include**,
a plain named.conf fragment you include once. **Create the file first** —
BIND refuses an include of a missing file, and then named-checkconf, a reload
or a restart of named all fail:

    goddns zone init                            # creates /etc/named/goddns-zones.conf, empty
    # then, in named.conf:
    include "/etc/named/goddns-zones.conf";     # managed_include
    named-checkconf && rndc reconfig

and their files in `managed_zone_dir` (default `/var/named`) as
`<zone>.hosts` — ordinary static master zones you can open with vi/nano;
goddns edits them in place too (no need to list them in `editable_zones`).
The include stays yours to edit by hand: add or remove a stanza and goddns
sees it, because what exists is always read back from BIND
(`named-checkconf -p`) and from that file, never from a database.

- **Create** writes a minimal zone (one-line SOA, the NS you give or
  `zone_ns`), `named-checkzone`s it, adds the stanza, runs `named-checkconf`
  on the whole config and only then `rndc reconfig`. If any check fails,
  everything is put back. A zone that already exists anywhere in the BIND
  config, or a file already at the path, is refused.
- **Inside another zone served here** (e.g. `zone.ddns.example.com`), the
  preview lists the parent's records the new zone will **shadow** (BIND
  answers from the most specific zone) and warns if the parent has no NS
  delegation for it yet.
- **Delete** works only for zones in the managed include — a zone defined
  anywhere else (by you, a panel) is refused with where it lives. Its stanza
  is removed with the same checks; its file is **moved aside**
  (`<file>.deleted-<UTC time>`), never deleted; its grants go with it.
- **Assign** grants the new zone to a `user`-role login (the same as
  `goddns user grant`).
- With `zoned_socket` set, the web UI and API write through the root helper
  (the daemon can't write named's files or run `rndc`); the console acts
  directly as root.
  The packages restart `goddns-zoned` together with `goddns` on upgrade: it
  runs the same binary and re-reads goddns.conf on every request, so an old
  helper next to a new daemon would reject new config keys (and with them
  every web/API static edit).
- `zone_hostmaster` sets the SOA contact of new zones (default
  `hostmaster.<zone>`).

DDNS needs a **dynamic** zone (RFC 2136 updates): goddns refuses a DDNS
token in a static one, since it could never update anything.

## Importing and exporting zones

**Import** brings a zone over from where it is served now — a cPanel / BIND
zone file, or `dig AXFR` output — in the admin UI:

- **New zone from a zone file** (zones page, admins): the zone is created like
  any other (`zone create`, its own SOA and NS), then the file's records go in
  as one checked write.
- **Import into a zone** (zone page): *Add what's missing* (any login that may
  edit the zone; deletes nothing, safe to run twice) or *Replace the zone*
  (admins; records the file doesn't have are deleted).

Before anything is written the file is checked and every record listed with a
box to untick: SOA, apex NS and DNSSEC are never imported (goddns and BIND set
their own), names outside the zone or `$INCLUDE` refuse the file, a CNAME
clash is shown, and **cPanel leftovers are flagged** — the panel's own names
(`cpanel`, `webmail`, `whm`, `_cpanel-dcv-test-record`, …) come unticked, and
records that point at the old server (the address the panel names use: the
site, MX, SPF `ip4:`, cPanel's DKIM key) are marked so they can be changed once
the new hosts are ready. Limits: 2,000 records / 512 KB.
The import is snapshotted first, so it shows in the zone's history and Undo
takes it back. Moving a domain off cPanel hosting: while the account exists,
the public secondaries keep serving the cPanel copy (the DNS cluster treats
the new zone as a duplicate), so edits made here don't show outside yet.
Once the imported zone looks right, terminate the cPanel account *without*
"Keep DNS zones": its copy leaves the cluster and this zone takes over — the
zone page's nameserver check shows when the secondaries serve its serial.

**Export** (zone page, any login that may open the zone): the zone as served
(AXFR), or any version from its history, as a BIND zone file, CSV or JSON;
optionally without SOA and NS for another provider. DNSSEC signatures are left
out. On the console, `goddns zone <name> -export` does the same.

## DynDNS under a customer's own domain

On the page of a static zone edited here, **DynDNS on this domain…** makes a
dynamic child zone, e.g. `dyn.example.com` — the same shape as a
`ddns.example.net` under `example.net`. The parent stays static.

- The child gets `update-policy { grant <tsig_name> subdomain dyn.example.com. A AAAA; }`:
  only goddns' DDNS key, only A/AAAA, only inside it.
- Its file lives in `<managed_zone_dir>/dynamic/` (named writes it and its
  journal there).
- The parent gets the NS delegation in one checked write, snapshotted and
  undoable.
- If the parent is answered on the internet by someone else (Cloudflare…),
  the wizard shows the NS records to add there.
- The child goes to the parent's holders. Names are then made on the DynDNS
  page as usual.
- One per parent. **Remove…** undoes it: the delegation goes, the zone is
  deleted (file and journal moved aside), and its names and tokens go too.
  Audited `dyndns-setup` / `dyndns-remove`.

## Zones (read-only BIND introspection)

A read-only view of the BIND config — what zones exist, which are dynamic,
the TSIG keys, and a health check of the whole setup:

    goddns zones                 # CLI table + checks
    goddns zones -check          # + probe every zone's nameservers for serial agreement
    # …and the "zones" link in the admin dashboard ("check nameservers live" adds the same)

It does **not** edit anything. To stay robust it doesn't parse raw
named.conf (includes/views/comments make that fragile) — it runs
`named-checkconf -p`, i.e. BIND's own parser, and reads the normalised
output. The checks catch the exact foot-guns from day-to-day DDNS:

- a zone that grants a TSIG key which isn't defined (updates would be REFUSED)
- a zone that's dynamic via IP `allow-update` only (no key)
- goddns's own `tsig_name`/`tsig_secret` vs the key in named.conf — flags a
  missing key (REFUSED), a secret mismatch (NOTAUTH), or "✓ matches and is
  granted". Secrets are never printed.

The **CLI** run as root works out of the box. The **web page** needs the
goddns service user to be able to read named.conf and its includes — add it
to the `named` group once:

    usermod -aG named goddns && systemctl restart goddns

`named_conf` in the config overrides the path (default `/etc/named.conf`).

### Per-zone live view (AXFR)

The zones list shows *metadata*; to see the **actual records** of one zone:

    goddns zone home.myip.gr            # SOA/serial, NS, MX, every record + dynamic status
    goddns zone myip.gr -export         # loadable zone-file snapshot (a backup)
    goddns zone myip.gr -check          # + probe each NS live for the serial it serves
    # …or click a zone name in the admin "zones" page

The view always runs the offline **SOA-vs-NS** checks (is the SOA primary in the
NS set? do in-zone nameservers have glue?). `-check` (and the "check nameservers"
link in the admin page) adds the live probe: it queries every apex nameserver
directly for the zone's SOA and reports which serial each one serves — so a
secondary stuck on an old serial (the classic propagation foot-gun) shows up at
a glance instead of via manual `dig`. The nameservers are probed concurrently
with short timeouts. In-zone nameservers are reached via their glue; an
out-of-zone nameserver without glue is resolved through the configured
`dns_server`, so on a pure authoritative host (no recursion) such a nameserver
may show "no address" — point `dns_server` at a recursive resolver if you need
those resolved.

This reads the **live** zone straight from BIND over **AXFR** (zone transfer),
so for a dynamic zone you see the journal-merged contents — exactly what the
server answers — without `rndc freeze`/`thaw`. It's read-only: AXFR is a query.

It needs BIND to allow the transfer. goddns runs locally, so the simplest
one-time enablement covers every zone, in `options { }`:

    allow-transfer { localhost; };
    # or, key-only (no IP is opened — goddns authenticates with its TSIG key):
    allow-transfer { key "ddns-update."; };

goddns tries unauthenticated first, then falls back to the TSIG keys defined
in named.conf automatically (only when the server actually refuses, and
bounded by a deadline). If the transfer is refused, the command/page prints
exactly what to add. goddns never edits named.conf — enabling the transfer
is a deliberate one-line change you make yourself.

If a zone is **DNSSEC-signed**, the view flags it and the `-export` header
warns: the dump includes RRSIG/DNSKEY/NSEC(3), which expire and are managed
by BIND (inline-signing) — restore the unsigned source and let BIND re-sign
rather than re-importing the signed records by hand.

### Zone history (snapshots + diff)

The `serve` loop keeps a versioned history of **every** zone (not just the ones
goddns updates): it watches each zone's SOA serial and, whenever it moves,
transfers the zone and stores a canonical snapshot in the SQLite DB. Strictly
read-only — AXFR + SOA queries, never a write.

    goddns zone myip.gr -history     # list snapshots (serial, time)
    goddns zone myip.gr -diff        # what changed in the most recent snapshot

The admin per-zone page has a **history** link showing the same snapshot list
and the latest change inline.

This answers "who changed what, when" — e.g. a panel client editing their
MX/SPF/DKIM/DMARC and breaking mail: the diff shows exactly which records moved,
and the snapshot is the basis for a future rollback. It captures any master zone
BIND will transfer, including cPanel/DirectAdmin/Virtualmin file-managed ones,
without ever touching how they're managed. Tunables (defaults shown):

    history_interval = 300   # SOA poll period in seconds; 0 disables
    history_keep     = 50    # snapshots retained per zone

### Editing records (`goddns record`)

Edit arbitrary records in a **dynamic** zone via signed RFC2136 UPDATEs — any
type (A/AAAA/CNAME/MX/TXT/SRV/CAA…), not just DDNS A/AAAA. It shows a diff, asks
to confirm, and snapshots the zone first so the change is reversible:

    goddns record add    ddns.myip.gr 'vpn.ddns.myip.gr. 60 IN A 203.0.113.9'
    goddns record del    ddns.myip.gr 'vpn.ddns.myip.gr. 60 IN A 203.0.113.9'
    goddns record delset ddns.myip.gr mail.ddns.myip.gr MX     # delete a whole RRset
        -y    skip the confirmation prompt

Per the invariant it **refuses** a static/panel-managed zone (cPanel/DirectAdmin/
Virtualmin/hand-edited) and never converts one — it only touches zones that are
already dynamic and grant a TSIG key goddns holds, and it targets the
most-specific zone (a record for a delegated child isn't sent to the parent).
The right key is auto-selected from the keyring per the zone's `update-policy`.
goddns checks zone+key; **BIND's `update-policy` is the actual per-name/type
enforcer**, so the blast radius is exactly what that key is granted — an
out-of-policy edit is rejected by named (NOTAUTH/REFUSED). Every change is
snapshotted first (it refuses to mutate if it can't capture a restore point).

The same editing is in the **admin per-zone page**: dynamic zones show an "add
record" box and a `del` button per row, each with a CSRF-checked confirm + diff
(static/panel zones stay read-only). Audited, snapshotted, same invariant.

### Rolling back (`goddns record restore`)

Every record edit — and every external change BIND makes — is snapshotted (see
[history](#history)). Restore rolls a dynamic zone, or an enabled static one,
back to any snapshot:

    goddns record restore ddns.myip.gr          # list snapshots (with ids)
    goddns record restore ddns.myip.gr 41       # preview the delta, confirm, apply

It is a point-in-time **content** restore, not a serial rollback: it computes a
*forward* delta (records the snapshot had but live lost → add; records live
gained since → remove) and applies it as one signed UPDATE. The SOA serial keeps
moving forward and DNSSEC stays with BIND — replaying an old serial would break
secondaries and stale signatures would break validation, so SOA/RRSIG/NSEC*/
DNSKEY/CDS/CDNSKEY are left untouched. The restore is itself snapshotted first,
so it is undoable. The admin **history page** has a `restore` button per
snapshot (same confirm + diff, audited). This is the "the client broke their
DKIM at 14:00 — put it back" button.

On an **enabled static zone** the same delta is applied **in the file**: one
surgical write of only the records that differ (through `goddns-zoned`;
never a whole file), checkzoned, backed up and reloaded like any edit. Each
record to remove must still be there and each one to add must not be, checked
under the file lock — if the zone changed since the preview, nothing is
written ("reload and try again"). A file layout goddns won't edit line by line
(e.g. a record whose neighbour inherits its owner) is refused, and the restore
is then done by hand or with `goddns zone edit`.

### Editing static zones in place (file-as-truth)

goddns can also edit a **static** zone's file directly — the records you keep in
a hand-written zone file, not a dynamic/RFC2136 zone. It is **file-as-truth**: the
file is the single source of truth, goddns rewrites only the changed record's
line(s) (your comments / `$TTL` / ordering survive), bumps the serial,
`named-checkzone`s, backs up the previous bytes, writes atomically, and
`rndc reload`s. It **coexists with `nano`**: an edit is done under an advisory
lock with a byte-compare, so a concurrent hand-edit is refused ("changed under
you — reload"), never clobbered. It never touches a dynamic zone (those use
`record`), a slave, a panel-managed zone (a file under a panel's tree, or any
zone on a server that runs cPanel/DirectAdmin/Plesk/ISPConfig/Virtualmin — a
zone merely *copied* from a panel box, header comments and all, is fine), a
zone **signed in its file**
(RRSIG/DNSKEY present — edit those via `named`'s inline-signing, whose *unsigned*
source goddns happily edits and lets named re-sign), or one you didn't enable.

    goddns zone enable example.com        # safety check, then adds it to editable_zones_file
    goddns zone disable example.com       # read-only again (the zone itself is untouched)
    goddns record add myip.gr 'www.myip.gr. 300 IN A 203.0.113.9'   # surgical, in place
    goddns record del myip.gr 'www.myip.gr. 300 IN A 203.0.113.9'
    goddns zone edit   myip.gr            # whole-file edit in $EDITOR (raw mode, CLI-only)
    goddns zone import myip.gr file.db    # replace from a file (checkzone-gated)
    goddns zone export myip.gr            # dump the raw file

**Enabling from the admin UI.** A static master zone's page has an
**enable in-place editing** button (and **disable** once enabled), admin only,
with a confirm step. It goes through the root helper `goddns-zoned`, which
re-runs the same safety check as `zone enable` on its own config and writes
`editable_zones_file` (default `/etc/goddns/editable-zones`, a plain
one-zone-per-line list, `root:goddns 0640`). The daemon only reads that file.
Zones listed in goddns.conf `editable_zones` (legacy) stay editable and are
shown as such; `goddns zone enable <zone>` and then dropping it from that line
moves one over. Zones goddns created are always editable.

**Record forms in the admin UI** (any editable zone — dynamic or enabled
static, and a granted user's own zones): a form per type — A, AAAA, CNAME, MX,
TXT, SRV, CAA, NS, PTR — that checks the values (an IPv6 address in an A
record, an MX priority over 65535, an SRV name that isn't `_service._proto`,
a CAA tag ... are refused before anything happens), plus **mail helpers**:

- **SPF**: who may send (MX, A, ip4/ip6 networks, provider includes) and what
  happens to everything else (`-all` / `~all` / `?all`). **Import**: paste the
  record a provider gives (quoted or not, split into strings or not) and the
  fields are filled from it to check first; terms the fields don't model
  (`a:host`, `exists:`, `redirect=` …) are kept as "other terms". SPF stops
  at the first matching term, so a record with `-`/`~`/`?` on anything but
  `all` keeps all its terms, in order, in "other terms"; a record that ends in
  `redirect=` gets no `all` (it would make receivers ignore the redirect);
- **DKIM**: selector + the public key pasted as your mail server shows it
  (PEM, a `p=` value or the whole record) → `<selector>._domainkey`, split into
  255-byte strings for you;
- **DMARC**: policy, reports, alignment → `_dmarc`.

**PTR records**: the PTR form takes the **IP address** and works out the
record's name, and **zones → "add a PTR by IP address"** finds the reverse
zone for you (the most specific one served here that holds the address — for
a user, one of theirs). The host name is always a full name
(`mail.example.com`). If the host's own zone is served here too, the check
warns when its A/AAAA (through CNAMEs or a wildcard in that zone) doesn't
point back to the address — mail servers want forward-confirmed reverse DNS.
A record whose name belongs to a more specific zone served here (a PTR in a
/16 zone when the /24 zone exists) is never answered from where it was put:
that is a warning too.

Every row has **edit**: the form opens filled in from the record, and saving
**replaces** it in **one** change (one UPDATE / one file write) — a new value
that fails `checkzone` never leaves the old one deleted, and if the record
changed meanwhile nothing is written. Before the confirm, the record is
checked against the live zone: a CNAME sharing its name with anything else is
refused; a second SPF at a name, an SPF needing more than 10 DNS lookups or a
DMARC outside `_dmarc` are warnings. On a static zone the preview also runs
the same `named-checkzone` the write will, so a change it would refuse (an MX
to a name with no address, …) is shown on the form, not after "apply"; a
write refused or failed at apply is logged (`record-…-refused` / `-failed`). The confirm page shows
the diff, as for every write; text in Greek or other scripts is shown as
itself, not as `\DDD` escapes. A zone-file line can still be typed under
"advanced".

The same `add`/`del` is in the **admin per-zone page** for enabled static zones
(structured edits only; raw whole-file mode stays on the CLI). Every change is
captured by the history poller (it watches static zones too), so a `nano` edit
and a goddns edit both show up in `goddns zone … -history` / `-diff`.

**Permissions — the daemon write path.** The CLI (run as root) needs nothing
extra. For editing from the **web UI**, the goddns *daemon* would need to write
the zone file and run `rndc` — which on an internet-facing box you may not want.
The package therefore ships a small **privileged helper**, `goddns-zoned` (a
systemd unit, disabled by default), that runs as root and does the file write +
reload; the daemon connects to it over `/run/goddns/zoned.sock` (root:goddns,
0660) and sends only **structured ops** that the helper **re-validates against
its own config**. So the internet-facing daemon never holds a `/var/named`
descriptor. Turn it on with `systemctl enable --now goddns-zoned`; the daemon
uses `/run/goddns/zoned.sock` by default (`zoned_socket`). Set
`zoned_socket = ""` to let the daemon write directly (then grant it the perms
yourself — the packaged unit's `ProtectSystem=strict` doesn't allow it). goddns never edits `named.conf`
itself, and never auto-grants itself access to BIND's files — that stays your
call.

## Backup and restore

`goddns backup` (as root) writes **one verified archive** of everything needed
to rebuild the host's DNS:

- named.conf and the files it includes (keys, the managed include);
- **every zone file BIND serves** — and, for a dynamic zone, its `.jnl`
  journal, where its recent changes live;
- `/etc/goddns` (config, env, TSIG keys, certs, `proxy.d`, `editable-zones`);
- **consistent copies** of `goddns.db` and `auth.db` (SQLite `VACUUM INTO`,
  integrity-checked — safe while goddns is running), `mfa.key` (without it,
  enrolled authenticators stop working), `admin.secret`, the ACME storage;
- any extra paths you list (sshd, users, `/etc/letsencrypt`, ...).

Every archive carries a `MANIFEST` (sha256 + size per file) and is read back
against it before it is renamed into place, so an archive that exists is one
that reads. Archives are `goddns-YYYYMMDD-HHMMSS.tar.gz`, mode 0600 (they
hold keys); only those are ever pruned — other files in the directory are
left alone.

    goddns backup -dest /mnt/backup/dns -keep 15 -extra "/etc/ssh /etc/letsencrypt"
    goddns backup -verify /mnt/backup/dns/goddns-20261206-003000.tar.gz   # check + list

**Daily:** the package ships `goddns-backup.timer` (00:30, catches up after
downtime) **disabled**. Put the destination, retention and extras in
`/etc/goddns/backup.env` (example: `/usr/share/goddns/configs/backup.env.example`),
then:

    systemctl enable --now goddns-backup.timer
    systemctl start goddns-backup.service     # one run now; journalctl -u goddns-backup

**Restore** (paths inside the archive are the absolute paths without the
leading `/`):

- **One zone**, through the usual safe path (checkzone, backup of the current
  file, atomic write, reload):

      tar xzf goddns-....tar.gz -O var/named/example.com.hosts > /tmp/example.com.hosts
      goddns zone import example.com /tmp/example.com.hosts   # shows the diff, asks first

  (For a quick look at what changed recently, the zone's **history** page —
  automatic snapshots on every serial change — is usually enough.)
- **goddns's state**: stop goddns, put `var/lib/goddns/goddns.db`,
  `auth.db`, `mfa.key` back (owner `goddns`), remove stale `-wal`/`-shm`
  next to them, start goddns.
- **The whole host**: `tar xzf goddns-....tar.gz -C /` on a fresh install of
  BIND + goddns, then `named-checkconf` and start the services.


By default goddns logs to stderr (journald under systemd). On a busy DNS
host that journal is shared with named and friends, so the packaged config
sets a dedicated file:

    log_file   = "/var/log/goddns.log"
    access_log = "/var/log/goddns-access.log"

nginx-style split: `access_log` gets only the per-request `proxy-access`
lines, `log_file` keeps the events — DDNS updates, proxy errors/502s,
config reloads. Leave `access_log` empty to merge traffic into `log_file`;
leave both empty for journald. The package creates the files
(goddns:goddns 0640) and ships `/etc/logrotate.d/goddns` (weekly,
copytruncate). Both keys are hot-swappable — change/comment them and they
apply on the next reload tick.

`update_log` picks which DDNS update results get a line in `log_file`
(never the token; hot-swappable):

| level | logs |
|---|---|
| `all` | every request, including `nochg` (busy: clients poll every few minutes) |
| `changes` | everything but `nochg`: `good`, `badauth`, `badip`, `nohost`… — how you spot someone trying tokens |
| `updates` (default) | only `good`, the IP actually changed — the historical behaviour |
| `none` | no per-request lines |

A failed DNS write is always logged. Result lines look like
`update result=badauth proto=simple peer=203.0.113.9 fqdn=- ip=-` (behind a
trusted proxy `peer` is the forwarded client, with `via=<proxy>`); a `good`
keeps its `updated <fqdn> -> <ip>` line. At most 20 result lines a second are
written — a token-guessing flood can't fill the disk — and the rest are
summarised as `update: N result lines suppressed`.

Names: a DDNS hostname may be given relative to its zone (`home`, `@` for the
apex) or in full, with or without the trailing dot. A dotted name that is
neither inside the zone nor absolute (`home.example.net` for zone `myip.gr`)
is refused as ambiguous. In record lines (`goddns record add`, the zone page)
an owner typed in full without the dot is taken as absolute too, instead of
becoming `name.zone.zone`.

## Config hot reload

`/etc/goddns/goddns.conf` is polled cfm-style (mtime+SHA-256, every
`reload_interval` seconds; `systemctl reload goddns` / SIGHUP forces it).
TSIG key/secret, `dns_server`, `trusted_proxies` and `reload_interval`
apply live. Changes to `listen`, `tls_mode`, cert paths, `acme_*` or
`db_path` are detected and logged as needing a restart.

## Manage records

    goddns token add  -fqdn home.myip.gr -zone myip.gr -ttl 60 -note "customer X, office router"   # prints token once
    goddns token list
    goddns token del  -fqdn home.myip.gr

The FQDN must also appear in the zone's `update-policy`, otherwise BIND will
(correctly) refuse the update.

## Who did what

Every operator action (the `admin-audit` lines) is also kept in `goddns.db`
for two years, past the log's rotation: the admin UI's **Activity** page, or

    goddns activity [-q home.example.com] [-user chris] [-n 50]
    goddns activity import /var/log/goddns.log*     # once: the actions of old logs (.gz too)

The import skips what is already there, and fills in who made each DynDNS name
that has no creator recorded yet. Failed sign-ins stay in the log only (anyone
can cause them).

The DynDNS page shows admins, for each name:

- **For** — the login that made it for itself or that it is assigned to, and
  staff's note. A name an admin adds in the UI needs one of the two; on the
  command line and the API they are optional (`-for`, `-note`; `"for"`,
  `"note"`). A login picked there gets the name by name grant.
- **Created by** — who, when and how (web UI, API token, command line).
- **Router last seen** — also the address the last accepted update came from,
  which isn't always the address it sets (`?myip=`), and its client.

The note is staff's: a user-role login never sees it. Nor does it see who made
or owns a name lent to it, or that name's client.

## Client usage

Simple (server reads the source IP from the connection — the public IP as seen
on the wire, which is exactly what you want for DDNS):

    curl "https://sdns.myip.gr:8245/update/<token>"
    curl "https://sdns.myip.gr:8245/update/<token>?ip=203.0.113.10"   # explicit
    curl "https://sdns.myip.gr:8245/update/<token>/203.0.113.10"      # path style

DynDNS2-compatible (for off-the-shelf router clients):

    https://sdns.myip.gr:8245/nic/update?hostname=home.myip.gr&myip=<ip>
    (token as HTTP Basic password, or ?token=)

Responses follow DynDNS2 conventions: `good <ip>`, `nochg <ip>`, `badauth`,
`nohost`. `nochg` skips the DNS write entirely, so a 1-minute cron causes no
zone churn.

MikroTik: import `configs/mikrotik-ddns-minimal.rsc` — a one-shot import
that creates both the script and the 3-minute scheduler (edit the URL
first). `configs/mikrotik-ddns.rsc` is the verbose variant with logging.

**The URL is the credential.** A bare GET with a valid token performs an
update with the caller's source IP — that is the point of DDNS, but it also
means anything that fetches the URL flips your record. Chat apps
(Slack/Discord/Telegram/Teams) auto-fetch pasted links from their preview
bots, and some AV/browser products scan clipboard URLs. Never paste a full
update URL anywhere; if one leaks, `goddns token del` + `add` immediately.

## Reverse proxy mode (optional)

A second TLS listener (`proxy_listen`, default `:443`) that routes by
hostname to internal upstreams — built for things that can never have a
proper hostname + certificate on their own: iDRAC/iLO/IPMI consoles,
switches, UPSes. It turns on by itself as soon as there is a vhost (or the
admin UI is enabled); `proxy_enabled = false` forces it off. With `:443` an
http→https redirect listens on `:80` too (`proxy_redirect_listen = ""` to
skip it).

    [proxy."orion-idrac.internal.myip.gr"]
    upstream    = "https://10.23.201.200"    # reachable via LAN/VPN
    allow       = ["84.54.49.0/24"]          # client CIDRs — ALWAYS set for BMCs
    rate_limit  = 10                         # req/s per client IP (burst 2x)
    bmc_compat  = true                       # Dell iDRAC / HP iLO — see below

#### `bmc_compat` — when the BMC's web UI loads but the console returns 400

Dell iDRAC (and some iLO firmware) validate that the request's `Origin`/`Referer`
are **same-origin** with the address they serve at, and emit **absolute redirects
to their own IP**. Behind a reverse proxy that breaks two ways:

- With the default Host rewrite (Host = the BMC's IP), the login page loads, but
  the **virtual console returns `Access Error: 400 -- Bad Request`** (your browser's
  Origin is the public name, not the BMC's IP), and navigation bounces you to the
  raw `https://10.23.201.200`.
- With `preserve_host = true` (Host = the public name), iDRAC **rejects the
  unknown Host with 400** outright.

`bmc_compat = true` threads the needle: it keeps `Host` = the upstream (so the BMC
accepts it), rewrites the outbound `Origin`/`Referer` to the upstream origin so the
console's same-origin check passes, and rewrites self-referential `Location`
redirects back to your vhost so navigation stays on the proxy. Leave it **off** for
normal apps (Home Assistant, NAS UIs) — they want the real `Origin`. It is mutually
exclusive with `preserve_host` (it forces `Host` = upstream).

#### `console_ports` — the virtual console (KVM) lives on a separate port

A BMC's web UI is on 443, but its **virtual console** (the actual KVM stream) usually
runs on its **own port** — iDRAC8's HTML5 console is `wss://<host>:5900`, and other
vendors use other ports. goddns proxies 443; that port isn't covered, so launching the
console fails with `ERR_CONNECTION_REFUSED`. List the extra port(s) and goddns opens a
TLS listener for each, routes by SNI, and splices the (opaque) console stream to the
**same upstream host** on that port:

    [proxy."idrac.internal.myip.gr"]
    upstream      = "https://10.23.201.200"
    allow         = ["84.54.49.0/24"]   # enforced on the console port too
    bmc_compat    = true
    console_ports = [5900]               # iDRAC8 HTML5 KVM; other BMCs differ

Notes: the listener TLS-terminates with the same cert (so the browser sees a valid cert
for your public name) and re-originates to the BMC; the host's `allow` CIDRs and the
console bandwidth both flow through (you'll see it on the **Proxy traffic** panel).
Listeners are **hot-reloaded**: a port added (or removed) in the admin UI or a fragment
opens/closes on the next config reload — no restart — and established console sessions
on a removed port keep running. Set the iDRAC Virtual Console plug-in to **HTML5** (the
Java/native viewer opens several more ports). And remember the listener is exposed —
keep `allow` set.

### Redirect hosts (parked domains)

A host can redirect instead of proxying: every request gets a 301 (or 302 /
307 / 308) to another URL, with or without its path and query.

    [proxy."parked-shop.example"]
    redirect      = "https://www.shop.example"
    redirect_code = 301          # default
    keep_path     = true         # /a?b=1 → https://www.shop.example/a?b=1

`upstream` and `redirect` are exclusive; the proxy-only settings
(`bmc_compat`, `preserve_host`, `upstream_verify`, `console_ports`) are
refused on a redirect, a target on the host itself (a loop) too. `allow`,
`basic_auth` and `rate_limit` still apply. On the plain-HTTP listener an
open redirect host (none of those three) goes straight to its target, with
no stop at https. The admin UI's *New host* form has a Proxy / Redirect
choice and *Also the www name*, which writes the same rule for `www.<name>`;
its preview says whether each name points here. CLI:
`goddns vhost set <host> -redirect URL [-code 301] [-keep-path]`.

With `tls_mode = "hybrid"` the certificate for a name outside our zones
comes by TLS-ALPN-01 (above).

### Drop-in vhost fragments (`proxy.d/`)

Besides the inline `[proxy."..."]` blocks above, goddns merges every
`/etc/goddns/proxy.d/*.conf` fragment into the config at load — the nginx
`conf.d` model. A fragment contains only `[proxy."..."]` sections; a host
defined twice (base file or another fragment) is rejected, and a broken
fragment fails the whole reload so the previous config keeps running. Your
hand-edited `goddns.conf` is never touched. The package installs a template at
`/etc/goddns/proxy.d/vhost.conf.example`:

    cp /etc/goddns/proxy.d/vhost.conf.example /etc/goddns/proxy.d/idrac.conf
    $EDITOR /etc/goddns/proxy.d/idrac.conf
    # picked up automatically within reload_interval (~20s), or now:
    systemctl reload goddns

The reload poll watches `proxy.d/` as well as `goddns.conf`, so adding or
editing a fragment is applied like an inline edit. A fragment that fails to
parse or validate is rejected as a whole and the **running config is kept** —
so a typo never takes the proxy (or DDNS) down on reload. One caveat: that
all-or-nothing applies at **startup** too — a broken fragment will stop
`goddns` from booting, so fix fragment errors via a reload (which keeps the old
config live and logs the offending file) before relying on a restart.

### Managing vhosts (`goddns vhost`)

Instead of hand-writing fragments you can let goddns manage them — one
`proxy.d/<host>.conf` per vhost, written atomically, validated before it lands:

    goddns vhost list                       # every vhost + whether goddns manages it
    goddns vhost set idrac.internal.myip.gr \
        -upstream https://10.23.0.5 -allow 10.23.0.0/16 -rate 5
    goddns vhost del idrac.internal.myip.gr
        -y    skip the confirmation prompt

`set` shows the rendered fragment and asks to confirm; it validates the upstream
(must be http/https), the `allow` CIDRs and the `user:bcrypt` `basic_auth`
entries up front, so a bad value is caught at write time, not on the next
reload. `set` is declarative — it writes the whole vhost each time. Per the
invariant goddns manages **only its own fragments**: a vhost you put in
`goddns.conf` (or a fragment goddns didn't name `<host>.conf`) is shown
read-only and `set`/`del` **refuse** it — edit it where it lives. Changes apply
within `reload_interval`, or run `systemctl reload goddns`.

The same is in the **admin dashboard**: managed vhosts get `edit`/`del` buttons
and there's an "add vhost" form, each with a CSRF-checked confirm showing the
fragment; base-config vhosts are marked `conf` and stay read-only. A write from
the UI reloads immediately. Generate `basic_auth` hashes with `goddns passwd`.

### DNS + certificates for the proxied names

The records never point at the 10.x addresses — every proxied name
resolves to the goddns host itself (which also avoids DNS-rebind
filtering). What you need depends only on the TLS mode:

**`tls_mode = "files"` with a wildcard cert (`*.internal.myip.gr`)** — the
simple case: **no new zone, no update keys, nothing dynamic.** One static
wildcard record in your existing zone and you're done:

    ; in myip.gr.hosts (static zone, no journal, no policy):
    *.internal    IN A    84.54.49.3        ; the goddns host

**`tls_mode = "acme"`** — each proxied host gets its own Let's Encrypt
cert, so goddns must be able to write `_acme-challenge.<host>` TXT
records. That needs a small dedicated **dynamic** zone, granted to the
**acme key only** — the `ddns-update` key is not involved anywhere:

    zone "internal.myip.gr" {
        type master;
        file "dynamic/internal.myip.gr.hosts";
        update-policy {
            grant acme-update. wildcard *.internal.myip.gr. TXT;
        };
    };

with the wildcard A living statically inside that zone file:

    $TTL 300
    @   IN SOA  sdns.myip.gr. hostmaster.myip.gr. (1 3600 900 604800 60)
        IN NS   sdns.myip.gr.
    *   IN A    84.54.49.3                  ; everything -> goddns

plus the one-time delegation in the parent: `internal IN NS sdns.myip.gr.`
Hosts added to the proxy table at runtime are picked up by the hot
reload, certs included — no restart.

**Adding proxy hosts to an existing DDNS zone** (no second zone): proxied
names can live straight in the `ddns.` zone you already run — and since
goddns owns that zone, it can create the DNS record itself, no
`rndc freeze`/named.conf involved:

    goddns token add -fqdn idrac.ddns.myip.gr -zone ddns.myip.gr
    curl "https://<goddns-host>:8245/update/<token>/<goddns-public-ip>"

then add the `[proxy."idrac.ddns.myip.gr"]` block. The first vhost (or the
admin UI) turns the proxy listener on, which needs one restart; everything
after that is hot.
For acme certs in that zone, widen the policy once:
`grant acme-update. wildcard *.ddns.myip.gr. TXT;`

### DDNS + proxy together: a home service on a dynamic IP

The upstream of a proxy rule doesn't have to be an IP — **it can be one of
your own DDNS hostnames**. That combination gives a service running at
home (dynamic IP, no ports 80/443, self-signed at best) a stable public
name with a real certificate:

    you, anywhere ──► https://monitor.internal.myip.gr (goddns proxy, real cert)
                          │ resolves chris.ddns.myip.gr on the spot —
                          │ authoritatively, on this very server
                          ▼
                      https://chris.ddns.myip.gr:8443 (home, dynamic IP)

Worked example — LibreNMS on port 8443 behind a home connection:

1. The DDNS part you already have: the home router updates
   `chris.ddns.myip.gr` every few minutes (MikroTik script / cron).

2. On the home side: port-forward `8443` to the LibreNMS box, and — since
   the only legitimate client is the proxy — restrict the forward to the
   goddns server's IP in the router's firewall.

3. One proxy rule:

       [proxy."monitor.internal.myip.gr"]
       upstream   = "https://chris.ddns.myip.gr:8443"
       allow      = ["94.67.0.0/16"]      # who may reach LibreNMS
       rate_limit = 20
       # upstream_verify stays off: the home service is self-signed;
       # the *public* side still serves the proper cert.

4. DNS + cert for `monitor.internal.myip.gr` exactly as above (static
   wildcard A → goddns; wildcard cert or acme).

When the home IP changes, the DDNS update lands in BIND and the proxy
picks it up on the next connection — it resolves the upstream name through
the same server that is authoritative for it, so there is no propagation
delay and the record's TTL doesn't even matter locally. Established idle
connections to the old IP age out within ~90 seconds.

Works the same for anything at home: Home Assistant
(`upstream = "http://chris.ddns.myip.gr:8123"`), a NAS UI, an IP camera
NVR — one `[proxy]` block each, all behind real TLS on one stable name.

### Zero open ports: SSH reverse tunnels (the whole LAN, not just one box)

If you can't — or don't want to — open ports at home at all (CGNAT, or
simply as a safety net), flip the direction: one always-on Linux box at
home (a Raspberry Pi is plenty) dials OUT to the goddns server over SSH
and carries the traffic backwards. Nothing at home is addressable from
the internet; every request still passes the proxy's allow list / basic
auth / rate limit / access log.

The key detail: the `-R` forward target is **any address the home box can
reach**, not just itself. One box exposes the entire LAN:

    -R 127.0.0.1:15601:localhost:8443        # LibreNMS on the box itself
    -R 127.0.0.1:15602:192.168.1.50:80       # an IP camera elsewhere on the LAN
    -R 127.0.0.1:15603:192.168.1.60:5000     # the NAS UI
    -R 127.0.0.1:15604:192.168.1.1:443       # even the router's own admin page

Each `-R` makes the service appear on the goddns server as a loopback
port (15601…), which is exactly what the proxy rules point at. Pick a
port range convention (e.g. 156xx = chris-home) and it stays readable.

**On the goddns server (sdns)** — a dedicated tunnel-only account, locked
down to exactly those loopback ports:

    useradd -r -m -s /usr/sbin/nologin tunnel    # -N sessions never spawn the shell

    # /etc/ssh/sshd_config.d/tunnel.conf
    Match User tunnel
        AllowTcpForwarding remote
        PermitListen 127.0.0.1:15601 127.0.0.1:15602 127.0.0.1:15603 127.0.0.1:15604
        PermitTTY no
        X11Forwarding no
        AllowAgentForwarding no

    # ~tunnel/.ssh/authorized_keys — key restricted to forwarding only:
    restrict,port-forwarding ssh-ed25519 AAAA... homebox-tunnel

`PermitListen` pins the loopback ports this key may claim; default
loopback binding means only the local proxy can reach them.

**On the home box** — a systemd unit that keeps the tunnel alive:

    # /etc/systemd/system/sdns-tunnel.service
    [Unit]
    Description=reverse tunnel to sdns (no inbound ports at home)
    After=network-online.target
    Wants=network-online.target

    [Service]
    ExecStart=/usr/bin/ssh -N \
        -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
        -o ExitOnForwardFailure=yes \
        -o StrictHostKeyChecking=accept-new \
        -i /etc/tunnel/id_ed25519 \
        -R 127.0.0.1:15601:localhost:8443 \
        -R 127.0.0.1:15602:192.168.1.50:80 \
        -R 127.0.0.1:15603:192.168.1.60:5000 \
        tunnel@sdns.myip.gr
    Restart=always
    RestartSec=10

    [Install]
    WantedBy=multi-user.target

`ExitOnForwardFailure=yes` + `Restart=always` is the self-healing pair:
if a forward can't be established the process exits and systemd retries.

**And the proxy rules** — one per service, exactly like any other upstream:

    [proxy."monitor.internal.myip.gr"]
    upstream   = "https://127.0.0.1:15601"
    basic_auth = ["chris:$2a$10$..."]
    rate_limit = 20

    [proxy."cam.internal.myip.gr"]
    upstream   = "http://127.0.0.1:15602"
    allow      = ["94.67.0.0/16"]
    basic_auth = ["chris:$2a$10$..."]
    rate_limit = 10

Adding another device later = one `-R` line, one `PermitListen` port, one
`[proxy]` block (hot-reloaded). A native `goddns tunnel` subcommand —
same model without sshd — is sketched in `BACKLOG.md`.

What you get per request: host-based routing, per-host client allowlist
(403), per-host HTTP Basic auth (401), per-host per-IP rate limiting
(429), an nginx-style access log line
(`proxy-access host peer "GET /" 200 11B 5ms`), upstream errors logged and
returned as 502, websocket/console streams proxied transparently, and
TLS ≥1.2 on the front regardless of how ancient the BMC behind it is.

**Basic auth** covers the case a CIDR allowlist can't: clients on CGNAT or
mobile networks with no stable source IP. Passwords are stored as bcrypt
hashes (the config refuses anything else); generate entries with:

    goddns passwd -user chris        # prompts, prints chris:$2a$10$...

    [proxy."monitor.internal.myip.gr"]
    upstream   = "https://chris.ddns.myip.gr:8443"
    rate_limit = 20                       # brute force hits 429 before auth
    basic_auth = ["chris:$2a$10$..."]     # instead of (or on top of) allow

When both `allow` and `basic_auth` are set, **both** must pass. The
`Authorization` header is consumed by goddns and never forwarded to the
upstream. Note: Basic sends the password on every request — it's fine
over the proxy's TLS, but treat it as a door lock for humans, not as a
substitute for the upstream's own login.
The http→https redirect listens on `:80` by default when the proxy is on
`:443` (`proxy_redirect_listen` changes it, `""` turns it off). No root
needed for :80/:443 — the unit ships `AmbientCapabilities=CAP_NET_BIND_SERVICE`.

What this is NOT: an edge/web-acceleration proxy. No caching, no
load-balancing, no WAF — for public web traffic keep angie/CFM in front.
This is an admin-plane proxy for a handful of consoles; treat the
`allow` list as mandatory, and prefer keeping it reachable only over
VPN when possible.

## Troubleshooting

**Service fails with `permission denied` on the config or cert.** The daemon
runs unprivileged (`User=goddns`). The package sets `/etc/goddns` to
root:goddns 0751 and `goddns.conf` to 0640 — but the **TLS cert** must also
be readable: `/etc/letsencrypt/live` and `archive` are root-only, so either
use the shipped certbot deploy hook to mirror the pair where goddns can read
it (recommended, keeps hot reload working):

    /usr/share/goddns/scripts/certbot-deploy-goddns.sh /etc/letsencrypt/live/<name>
    ln -s /usr/share/goddns/scripts/certbot-deploy-goddns.sh \
          /etc/letsencrypt/renewal-hooks/deploy/goddns.sh
    # goddns.conf: cert_file/key_file -> /etc/goddns/certs/{fullchain,privkey}.pem

or switch to `tls_mode = "acme"` (storage under /var/lib/goddns, owned by
the service user — no certbot involved at all).

**Updates fail with `SERVFAIL` (TSIG already accepted).** BIND could not
write the zone journal (`<zonefile>.jnl`). On EL systems `/var/named` is
root:named and NOT writable by named — dynamic zones must live in
`/var/named/dynamic/` (named-writable; also the SELinux-correct location):

    rndc freeze myip.gr 2>/dev/null || true
    mv /var/named/myip.gr.hosts /var/named/dynamic/
    # named.conf: file "dynamic/myip.gr.hosts";
    named-checkconf -z /etc/named.conf && systemctl reload named

Check `journalctl -u named | grep -iE 'journal|update'` to confirm — the
telltale line is `journal open failed: unable to create journal`.

**`REFUSED`** means the update-policy does not grant the key that exact
name/type; **`NOTAUTH`** means the TSIG key name/secret mismatch.

### Surviving manual edits on a dynamic BIND zone

The moment a zone has an `update-policy` (even just an ACME TXT grant) it
is **dynamic and journal-managed**, and three classic traps appear. Rules
learned the hard way:

- **Never edit-and-reload.** The only safe cycle is:

      rndc freeze <zone>                       # flush journal, pause updates
      $EDITOR zonefile                         # edit AND bump the serial
      named-checkzone <zone> /path/zonefile    # needs the file argument!
      rndc thaw <zone>                         # reload + fresh journal + NOTIFY

  `rndc reload <zone>` on a dynamic zone is *refused* by design
  ("dynamic zone"), and a bare `rndc reload` silently *skips* dynamic
  zones while reporting success — always verify with
  `dig +short SOA <zone> @localhost` afterwards.

- **`rndc: 'reload' failed: out of range`** = a stale journal that no
  longer matches the hand-edited file. Fix: `rndc freeze <zone>`,
  delete the `.jnl` next to the zone file, `rndc thaw <zone>`.

- **Slaves serve old data with the SAME serial.** Equal serial means "I'm
  current" — no transfer, ever. If you edited without bumping (or bumped
  before the final edit), the change is invisible to the world while
  `@localhost` looks fine. Bump again, thaw, then compare:

      for ns in localhost ns1.example.com ns2.example.com; do
        echo -n "$ns: "; dig +short SOA example.com @$ns
      done

  And remember public resolvers cache NXDOMAIN up to the SOA negative
  TTL — verify against the authoritative servers directly.

## If you ever front goddns with another proxy

Leave `trusted_proxies` empty while goddns is exposed directly — the safe
default. Only if you later put it behind a reverse proxy (CFM/angie/nginx),
set `trusted_proxies` to the proxy's source IP(s); goddns then honours
`X-Forwarded-For`, but only from those peers, and walks the chain
right-to-left to find the first untrusted hop — proper forwarded-header
validation instead of blind trust.

## Roadmap

See `BACKLOG.md` — cPanel/DirectAdmin/Virtualmin write backends, `goddns top`
termui dashboard, per-zone TSIG keys.
