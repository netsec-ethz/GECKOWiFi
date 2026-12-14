# GECKOGuard

GECKOGuard is an Android prototype that checks WiFi networks against
[GECKO](https://github.com/netsec-ethz/geopki), a geographic public-key
infrastructure. It was built for the Master's thesis *Securing Android WiFi
using GECKO* in the [Network Security Group](https://netsec.ethz.ch) at ETH
Zurich. An overview with demo videos is at <https://gecko.netsec.ethz.ch>.

## The idea

An SSID is just a name: anyone in radio range can broadcast it and run an evil
twin of a café's or a campus's network. A valid TLS certificate doesn't help,
because it proves who owns a domain, not that the domain belongs to the network
in front of you.

With GECKO, a network operator registers its network for the area it serves, in
a GeoCert with a `wifi` extension: the SSID, the security modes it offers, the
captive-portal domains with their keys, and for enterprise networks the
authentication servers. GECKOGuard looks up the registrations for the device's
location and compares the network with them. The map server's answers carry
proofs, so they can be fetched over the very network being judged: an attacker
can block an answer, but not forge one.

- **Open networks with a captive portal:** GECKOGuard joins the network,
  follows the portal's redirects and compares every page's domain and key with
  the registration. A copied portal, a lookalike domain or a switch to another
  server halfway through is a conflict.
- **Enterprise networks (802.1X):** comparing afterwards would be too late,
  because the password is already sent. GECKOGuard first joins with a public
  identity that carries no secret, fetches the registration and the user's
  realm record over that session, and then installs a profile that pins the
  authentication server. The device itself then refuses an impostor, on the
  first connection and on every reconnection.

Only a contradiction leads to a warning. Most networks won't be registered, and
warning about all of them would teach users to ignore warnings.

## Verdicts

| Verdict | Meaning |
|---|---|
| Verified | The network presented the identity registered for it here |
| Registered | Registered here and nothing contradicts it, but no identity was compared (e.g. a visitor whose home server can't be registered at this site) |
| Conflict | The network contradicts its registration, or the map server's proof failed. The only verdict that warns |
| Unrecognized | Registrations exist, but none matches what was presented (only if the SSID is shared or no SSID was given) |
| Unverified | Nothing that GECKOGuard can evaluate is registered for this network here |
| Unreachable | No trustworthy answer could be obtained |

## Repository

```
app/                 Android app (Kotlin, Jetpack Compose), see docs/architecture.md
  geopki/              Kotlin port of the geopki client: query encoding, tree, proofs
  verification/        verdict logic: map lookups, portal sessions, enterprise checks
  discovery/           captive-portal discovery (redirect probe)
  network/             scans, security-mode classification, joining networks
  enterprise/          onboarding, realm records, pinned profiles, accounts
portal/              captive-portal server for the testbed (Go)
lab/                 testbed: dashboard, certificates, RADIUS, routers, scenarios
lab-configs/         redacted router configuration snapshots
docs/                architecture and GeoCert format
```

## Building

Requirements: Android Studio (it brings the JDK Gradle needs), and a device
with Android 10 (API 29) or later.

The app has two build flavors that differ in the server addresses:

| Flavor | Map server | Extras |
|---|---|---|
| `emulator` | `10.0.2.2:1234` | simulated demo networks in the list |
| `device` | `192.168.137.1:1234` | none (the lab network, see [lab/README.md](lab/README.md)) |

```
./gradlew installDeviceDebug          # build and install on a connected device
./gradlew testDeviceDebugUnitTest     # unit tests
```

The unit tests need no servers. A few live tests talk to the lab's map server
and skip themselves when it isn't reachable. The geopki
port is checked against golden vectors generated with the Go code
(`lab/golden/regen.sh`).

The map server's key is built into the app
(`data/remote/PinnedServerKey.kt`). A different map server needs its key there.

### Map server

GECKOGuard needs a geopki map server with three extensions developed for this
thesis: generic GeoCert extensions with the `wifi` extension; typed entries,
which let a client fetch only the WiFi certificates of an area; and named
records (map version 3), which hold the realm records of enterprise
federations. They are being upstreamed to
[netsec-ethz/geopki](https://github.com/netsec-ethz/geopki).
How the testbed runs it is in [lab/README.md](lab/README.md#map-server).

## Documentation

- [docs/architecture.md](docs/architecture.md): components, how a check runs,
  the code, and a glossary
- [docs/geocert-wifi.md](docs/geocert-wifi.md): the GeoCert `wifi` extension
- [docs/realm-records.md](docs/realm-records.md): realm records, who registers
  them and how the app checks them
- [lab/README.md](lab/README.md): the hardware testbed, bringing it up, the
  attack scenarios
- [docs/troubleshooting.md](docs/troubleshooting.md): commands for when the lab
  misbehaves
- [portal/README.md](portal/README.md): the captive-portal server

## Limitations

The design assumes the check is part of the operating system's WiFi stack.
GECKOGuard is a regular app on public Android APIs, which leads to these
limitations of the prototype, not of the approach:

- It can't hold back Android's own sign-in page until its verdict exists, and
  it can't leave a network the user joined. A warning opens Android's WiFi
  settings instead.
- It checks a portal once, right after joining, by following redirects. Pages
  reached through a button, or a network that switches later, are not seen.
- It only runs while it is open.
- Android decides when an installed enterprise profile is used: it doesn't
  leave a working network for it, and a profile the user saved by hand takes
  precedence.
- Android shows a "Connect to device?" dialog for the onboarding session, and
  insists on server validation for it, so the app ships a CA for the
  onboarding server.

Limits of the design: GECKO verifies who serves a portal or an authentication
server, not the path the traffic takes, so an attacker who relays the genuine
portal unchanged passes as verified. A device that is wrong about its own
location can miss an attack. The map server only signs a new head when the map
changes, so an old answer can be replayed.

Shortcuts of the testbed: the map server stands in for a registration authority
(there are no Geo CAs), and the federation authorities that sign realm records
are test keys in a file the map server reads at startup.
