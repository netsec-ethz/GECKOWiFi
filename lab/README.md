# The testbed

The lab that GECKOGuard's `device` flavor runs against: two access points with
the same SSID, where router A is the genuine network and router B an evil twin.
A laptop runs the map server and the captive-portal server; an Android tablet
runs the app.

```
internet ── laptop WiFi ── laptop ── USB Ethernet 192.168.137.1
                              │                 │
                     WSL: map server       A  WAN 192.168.137.50, LAN 192.168.8.1
                     portal server              │
                     (.10 genuine, .20 attacker)
                                            B  WAN 192.168.8.115, LAN 192.168.247.1
```

| Device | Role |
|---|---|
| Laptop (Windows 11, WSL2) | Map server, portal server, internet sharing, builds |
| GL.iNet GL-MT300N-V2, "A" | Genuine access point |
| GL.iNet GL-MT300N-V2, "B" | Evil twin |
| Samsung Galaxy Tab A11 (WiFi only) | Test device |

The laptop shares its internet with A through Internet Connection Sharing; B
hangs off A's LAN, so it goes offline when A does. Both routers broadcast the
open SSID `Wipkingen Airport Free`, A on channel 1 and B on channel 11, and
(for the enterprise demo) the enterprise SSID `eduroam-lab`. The tablet is
WiFi-only, so its map-server queries always go through the access point it is
checking.

| | Address |
|---|---|
| Map server | `http://192.168.137.1:1234` |
| Portal server, genuine / attacker | `192.168.137.10` / `192.168.137.20` (ports 80, 443) |
| Router A | WAN `192.168.137.50`, LAN `192.168.8.1` |
| Router B | WAN `192.168.8.115` (reserved on A), LAN `192.168.247.1` |

## The dashboard

`lab/dashboard/` is a local web dashboard that shows the state of every part of
the lab and starts what's missing. Run `start-dashboard.cmd` (or `python
dashboard.py`) and open <http://127.0.0.1:8765>. **Start lab** brings the whole
laptop side up in order: Docker/Trillian, the map server, FreeRADIUS, internet
sharing and the firewall rules, and publishes missing realm records. It also drives the attack
scenarios (below). Use it instead of starting the pieces by hand.

The rest of this document is what the dashboard automates, for when something
needs doing directly.

## WSL

WSL must use mirrored networking: `networkingMode=mirrored` under `[wsl2]` in
`%USERPROFILE%\.wslconfig`, then `wsl --shutdown`. WSL then shares the laptop's
addresses, so the routers reach the map server and FreeRADIUS on
`192.168.137.1` directly. `hostAddressLoopback=true` under `[experimental]`
lets the laptop itself reach the map admin page on `192.168.137.1:1234`.

## Map server

The server is [geopki](https://github.com/netsec-ethz/geopki) with two
extensions from this thesis: generic GeoCert extensions with the `wifi`
extension, and typed entries (a client can fetch only an area's WiFi
certificates, and map heads are signed over their SHA-256). It runs in WSL from
the checkout the dashboard points at (`GEOPKI_DIR`, by default
`~/Thesis/geopki-typed`), with PostgreSQL and a Trillian log in Docker:

```bash
cd ~/Thesis/geopki-typed
source .envrc
go run ./cmd/geopki-server --address=0.0.0.0 --port=1234 \
  --trillian-address=127.0.0.1:8090 --clog-id=$CLOG_ID \
  --authorities=$NAMED_AUTHORITIES
```

`.envrc` holds `DATABASE_URL`, `CERT_INSERT_KEY`, `PRIVATE_KEY`, `CLOG_ID` and
`NAMED_AUTHORITIES`; copies are in `lab-secrets/geopki/`. The checkout must be
on the `named-records` branch (map version 3), and the database needs the
`named_records` table (`database/tables/named_records.sql`).

The admin page is at `http://192.168.137.1:1234/demo/admin.html` and needs the
insertion key. It lists every certificate and every realm record, and can
insert, remove and release both. For a realm record it also shows which sites
its visitors use it at, and flags a site that lists different servers for the
same realm.

The server's public key is pinned in the app
(`app/.../data/remote/PinnedServerKey.kt`); a server with a new key makes every
check a conflict until the pin is updated.

> Both extensions are being upstreamed to `netsec-ethz/geopki`. Once merged,
> name the exact branch or tag here and in the app's README.

## Certificates

The certificates registered in the lab are in `lab/certs/` as insertion
requests (JSON); paste one into the admin page to register it. The format is in
[../docs/geocert-wifi.md](../docs/geocert-wifi.md).

| File | Registers |
|---|---|
| `wipkingen-airport.json` | The open network `Wipkingen Airport Free` with its captive portal |
| `eduroam-lab.json` | The enterprise site `eduroam-lab`, federation `eduroam-lab`, everyone a visitor |
| `ethz-eduroam.json` | ETH's real eduroam, from its CAT profile (campus areas, not the lab) |
| `eth-visitors.json` | ETH's guest captive portal, from one observation |
| `demo-eduroam.json` | Stand-in hashes for the emulator's simulated entries |
| `mango-a.json` | The old `GeckoTest` portal, kept as a test fixture |

Remove a certificate's old version before inserting a new one, or both are
valid at once. Areas cover central Zürich so the demo works anywhere there.

## Captive portal

Router A runs [openNDS](https://github.com/openNDS/openNDS), which blocks a new
client and redirects it to the portal server on the laptop:

```
any http page → openNDS on A → http://login.airport-wipkingen.com/?tok=…
              → https://login.airport-wipkingen.com/          login page (primary)
              → https://pay.airport-wipkingen.com/checkout     payment page (delegate)
              → openNDS lets the client through
```

Both domains resolve to `192.168.137.10` in A's DNS. The portal server has to
run for logins to work; see [../portal/README.md](../portal/README.md). Router B
has no portal of its own: with no DNS entry it forwards the domains to A (a
relay, which correctly verifies); with its own entry it answers them itself
with its own key (the evil twin).

The portal certificates are signed by a lab CA; install it on the tablet so
Android's sign-in screen accepts the portal. The app itself doesn't need it.

## Enterprise (eduroam-lab)

The enterprise demo uses the SSID `eduroam-lab` (never `eduroam`, so a lab
account can't be offered at a real campus). The home realm is the fictional
`uni-wipkingen.ch`; the canonical names are in `lab/eduroam/names.env`, and the
test PKI is built by `lab/eduroam/make-pki.sh` into `lab-secrets/`.

FreeRADIUS runs in WSL, one instance per role
(`lab/eduroam/radius/setup-instances.sh` builds them from the stock config):

| Instance | Port | Server certificate | Role |
|---|---|---|---|
| legit | 1812 | Uni Wipkingen CA → `radius-service.uni-wipkingen.ch`, `onboard.gecko.ch` | The genuine site and home server |
| attacker-b1 | 1814 | Rogue CA, same names | Evil twin with its own CA |
| attacker-b2 | 1816 | Uni Wipkingen CA → `onboard.gecko.ch` only | Evil twin with a valid onboarding certificate but not the home server |
| attacker-b3 | 1818 | — | Keeps a victim connected, for data-plane demos |

Visitors get their home servers from realm records in the map
([../docs/realm-records.md](../docs/realm-records.md)). The lab has one realm,
`uni-wipkingen.ch`, in two federations: `eduroam-lab`, and `govroam` for the
scoping tests. Each federation has its own test authority; the authorities
file and the keys are in `lab-secrets/named/`.

To change a record, edit its spec in `lab/realm/records/<federation>/` and
press **Sign and publish** on the dashboard. That runs
`lab/dashboard/wsl/actions.sh realm-publish`: it converts each spec with
`lab/realm/named-payload.py`, signs it with the federation's key, submits it
and releases. The dashboard warns 30 days before a record expires.

Before a run, remove any manually saved `eduroam-lab` on the tablet (Android
prefers a user-saved network to a suggestion) and enter the test password once
in the app.

## Scenarios

Open-network attacks are configured with `lab/scenarios/scenario.ps1 <id>`,
which sets Router B's DNS and portal and prints the portal commands to run on
the laptop; `reset.ps1` returns B to the plain evil-twin baseline. The
dashboard has the same scenarios as buttons.

| # | Scenario | Expected |
|---|---|---|
| Genuine | Router A's real portal | Verified |
| S0 | B relays A's whole portal unchanged | Verified (correct for the portal; see the design's limits) |
| S1 | Copied portal, same domain, attacker's key | Conflict |
| S2 | Lookalike domain on the same SSID | Conflict |
| S3 / S3m / S3h / S3j | Genuine portal first, then a switch to the attacker (redirect, meta refresh, header, JavaScript) | Conflict at the switch |
| S4a | Payment page with the attacker's key | Conflict |
| S5a / S5b / S5c | Switch after a delay, by probe fingerprint, or after the user accepts | Missed (a limit of the one-time probe) |
| S6 | Login page over plain HTTP | Conflict |
| S7 | B blocks the map server | Unreachable |

The enterprise demo has four scenes; the dashboard drives Router B's modes:

| Scene | Running | Expected |
|---|---|---|
| 1 Genuine | Router A, legit RADIUS | Onboards, then connects with the pinned profile |
| 2 Rogue certificate | Router B (B1) | Onboarding fails, no password sent |
| 3 Withholding | Router B (B2), B blocks the map server | No answer, no password sent |
| 4 No GECKO | Router B (B1), a manual profile without pins | Android sends the credentials to the attacker (the baseline GECKO prevents) |

The data-plane attacker tooling (connectivity, sniffing, credential capture
for the keep-online scene) is documented in
[eduroam/attacker/README.md](eduroam/attacker/README.md); the dashboard shows
and drives it under Router B.

## Test data

- [golden/](golden/regen.sh): regenerates the app's golden vectors from a
  throwaway geopki server (`stack.sh`, port 1236), never the demo map.
- [density/](density/README.md): how much a WiFi lookup downloads in dense
  places, simulated and measured.

## Routers

Both routers run vanilla OpenWrt 25.12.6 (image built with `wpad-mbedtls` for
802.1X, LuCI and openNDS), flashed from the GL.iNet stock firmware so they can
be enterprise access points with dynamic VLANs. The first-boot configuration is
preseeded from `lab/eduroam/openwrt/mango-{a,b}/`.

SSH goes through a dedicated key (`~/.ssh/id_mango_rsa`; OpenWrt's dropbear has
no Ed25519), with B reached via `ProxyJump` through A:

```
Host mango-a
  HostName 192.168.137.50
  User root
  IdentityFile ~/.ssh/id_mango_rsa
Host mango-b
  HostName 192.168.8.115
  User root
  ProxyJump mango-a
  IdentityFile ~/.ssh/id_mango_rsa
```

Snapshot a router's config before and after any change with
`bash lab/eduroam/pull-router-configs.sh`, then commit `lab-configs/` and add a
line to `lab-configs/CHANGELOG.md`. The snapshots redact keys and passwords;
the full restorable archives are in `lab-secrets/router-backups/`.

### Flashing

The image, the step-by-step and the recovery procedure are kept with the
preseed files. In short: copy the image and the preseed archive to the router's
`/tmp`, verify the checksum, `sysupgrade -T` to test, then `sysupgrade -f` to
flash with the preseed. If SSH doesn't return, connect the laptop to the
router's LAN port and read `logread`; if the router doesn't boot, use U-Boot web
recovery (hold Reset while powering on, then upload firmware at
`http://192.168.1.1`). The images and GL stock firmware for reverting are in
`lab-secrets/firmware/`.

## Running the app

Install the `device` flavor (`./gradlew installDeviceDebug`) and tap a network
in the list. The connection the app makes is visible only to the app; to use a
browser on the network, force-stop the app and connect through Android's
settings.

```
adb logcat -s PortalDiscovery PortalCheckLog CertProbe NetworkObserver GeckoClient OnboardingSession
adb pull /sdcard/Android/data/com.thesis.geckowifi/files/portal-checks/
```

The second command fetches one JSON line per check, with every hop. Indoors,
mock the location (developer options) for repeatable results.

See [troubleshooting.md](../docs/troubleshooting.md) when something doesn't come
up.
