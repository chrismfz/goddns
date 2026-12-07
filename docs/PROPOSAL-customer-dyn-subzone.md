# Proposal: DynDNS under a customer's own domain (wizard)

Status: approved by Chris 2026-12-07 and built. Open questions answered with
the conservative defaults: customers run the wizard themselves (no approval
knob yet), A/AAAA only, default label `dyn`, the child is made right away and
the wizard shows the NS records to add when the parent is answered elsewhere.

## Goal

A customer with a zone here (e.g. `infected.gr`, given to their login)
wants DynDNS names under **their own** domain, such as
`home.dyn.infected.gr`, without depending on `ddns.myip.gr`.

The customer must not be able to break anything, so goddns does it with
a wizard. It follows the same shape we use ourselves:

| ours | the customer's |
|---|---|
| `myip.gr`: static, edited in place | `infected.gr`: static, edited in place (unchanged) |
| `ddns.myip.gr`: dynamic child zone, delegated from `myip.gr` | `dyn.infected.gr`: dynamic child zone, delegated from `infected.gr` |

The parent zone stays exactly what it is. Only a new child zone is
dynamic. goddns makes it, and nothing else can be updated through it.

## The wizard: "DynDNS on my domain"

It lives on the zone page of a zone the login holds, as "Set up
DynDNS…".

1. **Name.** The customer picks a label (default `dyn`; `home`, `ddns`, …):
   - one label, `a-z 0-9 -`;
   - not a name that already has records in the parent (it would shadow
     them, so the preview lists them and refuses);
   - not inside another zone served here.
2. **Preview** (nothing written yet):
   - the new zone: SOA, the NS records (`zone_ns`), and the
     `update-policy` it gets;
   - the delegation added to the parent: `dyn  IN NS ns1/ns2/ns3.myip.gr.`,
     as one checked write to the static parent;
   - where the parent's public nameservers are elsewhere (e.g. Cloudflare
     for `infected.gr`), the NS records the customer must add **there**.
     goddns can't write that zone.
3. **Create**:
   - the child zone is created in the managed include, through
     goddns-zoned like every zone create;
   - the delegation goes into the parent (static batch, snapshotted,
     undoable);
   - the child is granted to the same login;
   - audited `zone-create … dynamic=true` and `dyndns-setup …`.
4. **After**:
   - the zone page shows whether the delegation answers: the parent's NS
     for `dyn` publicly, and ns1/ns2/ns3 serving the child's serial;
   - the DynDNS page then offers names in `dyn.infected.gr`, with their
     own tokens, exactly as in `ddns.myip.gr` today.

**Undo** ("Remove DynDNS…"):
- the child zone is deleted (its file moved aside, as any managed delete)
  and the NS delegation is removed from the parent;
- every token in it stops working;
- confirmed first, listing the names that go.

## What goddns writes

The child stanza in `/etc/named/goddns-zones.conf`, like `ddns.myip.gr`'s
in named.conf:

    zone "dyn.infected.gr" {
        type master;
        file "/var/named/dynamic/dyn.infected.gr.hosts";
        update-policy { grant ddns-update. subdomain dyn.infected.gr. A AAAA TXT; };
    };

- The key is the existing DDNS key (`tsig_name`). Customers never see it:
  DDNS clients use goddns tokens, and goddns sends the signed UPDATE, as
  for `ddns.myip.gr`.
- The grant is limited to that zone's names and to A/AAAA (+TXT, if
  wanted for ACME), so an UPDATE through it can't touch anything else.
- The file lives in `/var/named/dynamic/` (named's journal directory),
  like the other dynamic zones.

## Distribution to ns1/ns2/ns3

**zonecloud** does it, with no change needed. Checked read-only on ns1:
`zcloudnode` keeps `/var/named/zones.conf` (slave zones from sdns), and
it already carries `slaves/infected.gr.db` from sdns next to the cPanel
copy. A new child zone on sdns reaches ns1/ns2/ns3 the same way.

## The rule this changes (AGENTS.md §1)

Today:
- goddns "never changes a zone's ownership model / never adds an
  update-policy to a zone";
- the zones it creates are static.

Proposed revision, which needs Chris's OK and the record of it in §1:

> goddns never changes an **existing** zone's model and never adds an
> update-policy to one. It may **create** a dynamic child zone (with
> update-policy for its own DDNS key, limited to that zone) through the
> DynDNS wizard, under a zone the requesting login holds; that zone is
> goddns-managed (managed include), and removing it is a normal managed
> delete.

Existing zones, `myip.gr` included, are never converted.

## Limits (proposed)

- Only under a zone the login holds (a grant). Admins can do it for any
  zone here.
- One DynDNS child per parent zone by default (`[dyndns] per_zone = 1`).
- Names per child: the existing DDNS limits per login.
- A user-role login runs the wizard themselves. Optionally,
  `[dyndns] approve = true` turns a customer's request into one an admin
  confirms.

## Open questions

1. Self-service for customers, or admin approval (`approve`)?
2. TXT in the grant (ACME DNS-01 for the customer's own certs under
   `dyn.…`) or A/AAAA only?
3. The default label: `dyn`?
4. When the parent's public NS are elsewhere (Cloudflare): create the
   child right away and show the NS to add, or wait until the customer
   confirms they added them?
