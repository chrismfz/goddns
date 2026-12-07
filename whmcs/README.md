# WHMCS module: mydns

`modules/servers/mydns/` is a WHMCS server module for goddns, modelled on
the ngm module. It does **one thing**: when an order is accepted, it creates
the customer's goddns login (once per WHMCS client) and the zone of the
ordered domain, given to that login.

It has **no** Suspend, Unsuspend, Terminate, ChangePackage or ChangePassword:
WHMCS can never delete, rename or switch off a zone. Those stay with staff on
goddns. A second domain of the same customer is a second order (a second
approval); it lands on the same login.

## goddns side

- `POST /api/v1/provision` `{login, password, client, domain, dry_run}`:
  201 made, 200 a retry that finds both already in place, 409 the login or the
  zone is someone else's (never adopted). Audited `provision …`.
- The token needs only the `provision` scope (admin logins only). It can't
  delete, edit or read zones.

On sdns (as root, once):

    goddns user add whmcs -role admin        # a login just for WHMCS (asks a password)
    goddns apitoken add whmcs -user whmcs -scopes provision -allow <rigel's address>/32

Keep the printed token: it goes into WHMCS.

## WHMCS side

1. Copy `modules/servers/mydns/` to `<whmcs>/modules/servers/mydns/`.
2. System Settings → Servers → Add New Server: module **mydns**, hostname
   `sdns.myip.gr`, Access Hash = the token, *Secure* on. The module talks to
   the API on **8245** (goddns serves `/api/v1` on its DDNS listener; the UI
   on 443 answers it with a redirect to its login), unless the hostname or the
   Server's port field names another (443/80 there are ignored). *Test
   Connection* checks the token and its scope. Client-area links go to the UI
   on 443.
3. A product (type Other) with module **mydns**, *Require domain* on, set up
   to run on order acceptance (not on payment), so staff approve every order.

## Behaviour

- Login: the service username, cleaned to goddns' rule (`a-z 0-9 . _ -`, 32
  chars) — or, when the client already has a live mydns service, that
  service's login. The client is sent as `whmcs:<client id>`; goddns only
  reuses a login it made for that same client.
- Password: the service password, for a new login only.
- A zone that already exists on goddns and isn't that login's, or a domain
  inside or above a zone served there (`www.myip.gr`, `com.gr`): refused, and
  nothing changes. The zone is checked before the login is made, so a refused
  order leaves no login behind.
- The service password must meet goddns' password policy; if not, Create
  says so — set another on the service and run Create again. (A domain still in the cPanel DNS cluster is created here
  anyway; the cluster treats it as a duplicate until the cPanel account goes.)
- Client area: the zone, the login, the nameservers (the product's
  *Nameservers* option — keep it equal to goddns' `zone_ns`), links to the zone
  page and Insights. No API call is made from it.
