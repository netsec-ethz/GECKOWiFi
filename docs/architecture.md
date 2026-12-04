# Architecture

How GECKOGuard checks a network, and where that happens in the code. The
reasoning behind the design is in the thesis; this document describes what the
prototype does.

## Components

| Component | What it does | In the testbed | In the code |
|---|---|---|---|
| GECKOGuard | Looks up registrations, verifies answers, judges networks, installs profiles | Samsung Galaxy Tab A11 | `app/` |
| Android WiFi | Scans and joins networks, runs EAP (wpa_supplicant), shows approval dialogs, picks networks from suggestions | One UI 8.5 | `NetworkObserver`, `SpecifierOnboardingSession`, `SuggestionProfileInstaller` |
| Local store | Saved answer, saved realm records, accounts (passwords encrypted with a Keystore key), verdicts | app storage | `RegistrationCache`, `AccountStore`, `VerdictStore` |
| Access point | Broadcasts the SSID. Open networks: captive portal. Enterprise: 802.1X authenticator in front of RADIUS | Router A genuine, Router B evil twin | |
| Portal server | The captive portal's pages | `192.168.137.10` genuine, `.20` attacker | `portal/` |
| Site RADIUS | The visited network's authentication server. Handles the onboarding identity itself (walled garden), proxies everyone else by realm | FreeRADIUS `legit` in WSL | `lab/eduroam/radius/` |
| Home RADIUS | The user's home institution's server; checks the password | the same FreeRADIUS instance | |
| Map server | GECKO map: what is registered at a place, with proofs and a signed map head | geopki + Trillian, `192.168.137.1:1234` | `GeckoClient`, key in `PinnedServerKey` |
| Realm-record server | Signed realm records: which authentication server a realm uses within a federation | `lab/realm`, `192.168.137.1:1235` | `RealmRecordClient`, key in `PinnedRealmKey` |

## Looking up a place

A lookup sends the cells around the device's position to the map server
(`POST /v1/query?c`, protobuf) and gets back the WiFi certificates of those
cells, the nodes of the tree, and a signed map head. An answer is used only if:

1. the map head's signature verifies with the pinned server key;
2. the nodes form one tree whose root is the signed root hash;
3. the tree contains every node the query covers;
4. every delivered certificate is listed in the tree, under exactly its types;
5. no WiFi certificate the tree lists is missing;
6. the map head is included in the server's signed consistency log.

A failure is treated as an attack (conflict), never as "nothing registered".
The certificates are then filtered: only those valid now, whose area reaches
the query circle, and, for a check, whose SSID is the network's.

**Radius.** A check queries 1.6 times the reported location accuracy, at most
100 m; a location less precise than that is refused rather than queried
wider. The background lookup for the network list asks for the widest area the
encoder allows (253 m).

**Saved answer.** The last verified answer is kept: its certificates, the
position and radius it was fetched for, and when. It stands in when the map
server can't be reached, for example behind a captive portal before login, and
lets an enterprise network be joined without onboarding. It applies where
`distance(fetched at, here) + query radius <= saved radius`, for at most 2
hours, because "nothing else is registered" only holds inside the area that
was asked for. An answer older than half that is confirmed by fetching just
the signed map head (`GET /v1/get-smh`): the same root hash means the same map.
Lookups happen when the app opens, every 5 minutes while it is open, after the
device joins a network, and when the internet comes back. A failed proof is
never replaced by saved data.

## Judging an open network

1. **Before joining:** the security modes the access point advertises are
   compared with the registration. A network must be of the registered kind
   and not weaker; a personal or open network must also offer the strongest
   registered mode, since leaving it out is how a downgrade works. A mismatch
   is flagged in the list.
2. **Joining:** the app joins the tapped access point itself
   (`WifiNetworkSpecifier`, bound to the BSSID) and sends every request over
   that network.
3. **Portal discovery** (`RedirectProbeSource`): request
   `http://connectivitycheck.gstatic.com/generate_204`, the URL Android uses,
   and follow redirects one at a time: HTTP redirects and `<meta refresh>`, at
   most 10, never forms or links. Every HTTPS page's key is recorded; any
   certificate is accepted, because the decision is made by comparing keys. A
   `204` means there is no portal, or the device is already logged in: then the
   domain registered for the SSID is checked directly.
4. **Judging the chain** (`VerificationEngine.verifyPortalHops`,
   `PortalSession`): every HTTPS page is judged, and the last page if it is
   plain HTTP. A registered primary domain with its key starts the session;
   after that only the same certificate's domains with their own keys are
   accepted. An unknown domain or key is a conflict. The result is the first
   conflict, otherwise the result of the last page.
5. **One operator per SSID:** if the network matches none of the certificates
   for its SSID, it contradicts them (conflict), unless a certificate marks the
   SSID as shared.

The rules the certificate format follows to fail safe (unknown values never
match, a domain without pins never verifies) are in
[geocert-wifi.md](geocert-wifi.md).

## Joining an enterprise network

Comparing after the handshake is too late: the password is already sent.
Instead, the password is only ever released into a profile that pins the
authentication server, and the platform's supplicant enforces the pins on every
connection.

**Where the pins come from.** For a local user, from the site's GeoCert (the
`aaa` entry for the user's realm). For a visitor of a federation, from the
realm record that the user's home institution publishes for that federation;
the visited site can't register servers for other realms. `AuthenticatedEapPins`
is the only type that carries pins, and it can only be made from a verified
GeoCert or a realm record with a valid signature. `EnterpriseProfileBuilder`
is the only code that can read a password, and it only accepts such pins.

**Cold start: onboarding** (`EnterpriseOnboarding`, `OnboardingSession`). When
no saved answer covers the network, the app joins it with a public identity
(`fetch@gecko.ch`, password `gecko`). The site's RADIUS server accepts it into a
walled garden that only reaches the map and realm servers. Over that session
the app fetches the site's registration and the realm records of the user's
accounts, verifies them, and leaves. Nothing secret is sent; an attacker can
accept the public identity too, but can only withhold answers, in which case no
password is sent.

**Warm start.** With a saved answer that covers the network, no onboarding is
needed; saved realm records are verified again before every use. This also
makes networks without onboarding support joinable, as long as the place was
looked up recently over another connection.

**Connecting.** The profile (CA certificate, server name, EAP method, outer
identity, and the password) is installed as a `WifiNetworkSuggestion`, which
Android then uses on its own, including every later reconnection. After the
connection, the negotiated security mode is read from `WifiInfo`; a weaker mode
than registered removes the profile and is a conflict.

## Security modes

An access point's advertised security is a claim; the GeoCert says what the
operator deploys; only the mode negotiated after association is authenticated.
`SecurityProfile` parses the RSN, WPA and OWE elements of a scan result into
the set of modes a client could end up in (after the Wi-Fi Alliance's WPA3
definitions). Android labels some combinations differently (AKM 1 with
required PMF is plain EAP to Android), and a specifier or suggestion must use
Android's label or it never matches, so the type the app requests is derived
separately (`EnterpriseSecurity`). Android also adds WPA3-Enterprise to every
WPA2-Enterprise suggestion and chooses the access point itself, so results are
recorded for the access point actually joined.

## Code

| Package | Contents |
|---|---|
| `geopki/` | Port of the geopki client: bit strings (`bitstring/`), tree nodes, hashes, signed map heads, RFC 6962 consistency proofs and answer verification (`crypto/`) |
| `data/model/` | `GeoCertificate` (the app's model) and `GeoCertificateFormat` (reads the server's format), verdict types |
| `data/remote/` | `GeckoClient` (lookups, map heads, proof checks), `PinnedServerKey` |
| `data/local/` | Saved answer, verdicts, history, check log |
| `verification/` | `VerificationEngine` (all checks), `PortalSession`, `GeoQueryEncoder`, `GeoArea`, `SavedAnswer`, `EnterpriseVerification`, `AdvertisedMatch` |
| `discovery/` | Portal discovery: `RedirectProbeSource`, `RedirectParsing` |
| `network/` | Scans (`NetworkObserver`, `ScannedNetwork`), `SecurityProfile`, the negotiated mode (`Association`), simulated demo networks |
| `enterprise/` | Onboarding, realm records, pins, profiles, accounts, saved registrations |
| `location/` | Location fixes |
| `ui/` | Compose screens; `VerificationViewModel` runs checks and lookups, `EnterpriseController` the enterprise flow |
| `di/` | `AppModule`, wiring |

Protobuf definitions for the map server and realm records are in
`app/src/main/proto/`. The onboarding CA is `app/src/main/res/raw/gecko_onboarding_ca.der`.

## Sequence diagrams

### Registration lookup

Runs on its own, not when the user taps a network.

```mermaid
sequenceDiagram
    autonumber
    participant App as GECKOGuard
    participant Store as Local store
    participant Net as Current route<br/>(WiFi or mobile data)
    participant Map as Map server

    Note over App: When the app opens, every 5 min while it is open (if the saved answer<br/>no longer fits), after the device joins a network, when the internet returns
    App->>App: Location fix
    App->>Net: POST /v1/query?c (cells covering a 253 m circle, all altitudes)
    Net->>Map: forwarded
    alt Server reachable
        Map-->>App: WiFi certificates + tree nodes + signed map head
        Note over App: Verify: signature (pinned key), tree, completeness, consistency
        alt Proofs valid
            App->>Store: Save the answer: certificates, position, radius, time
            App->>App: The list shows what is registered here
        else Proof fails
            App->>App: Untrusted. Saved data never replaces a failed proof
        end
    else Unreachable (WiFi-only device before joining, portal, blocked)
        Map--xApp: no answer
        App->>Store: Saved answer that still applies here?
        Store-->>App: Saved certificates, if so
        App->>App: The list shows the saved answer, marked as saved
    end
```

### Open network with a captive portal

The user taps an open network (testbed: `Wipkingen Airport Free` on Router A).

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as GECKOGuard
    participant OS as Android WiFi
    participant AP as Access point<br/>(openNDS)
    participant Portal as Portal server
    participant Map as Map server

    U->>App: Tap Wipkingen Airport Free
    App->>OS: requestNetwork: SSID + BSSID from the scan, no INTERNET capability
    OS->>U: Approval dialog
    U->>OS: Allow
    OS->>AP: Associate (open)
    OS-->>App: onAvailable(network)

    rect rgba(70, 130, 220, 0.12)
    Note over App,Portal: Portal discovery: plain GETs, any certificate accepted, every HTTPS key recorded
    App->>AP: GET http://connectivitycheck.gstatic.com/generate_204
    alt Portal in the way
        AP-->>App: 302 to the portal
        App->>Portal: GET http://login.airport-wipkingen.com/...
        Portal-->>App: 302 to https://login.airport-wipkingen.com/...
        App->>Portal: TLS handshake + GET
        Portal-->>App: Server certificate (key recorded) + 200 login page
    else 204: no portal, or already logged in
        App->>Portal: TLS handshake with the domain registered for the SSID
        Portal-->>App: Server certificate
    end
    end

    rect rgba(70, 130, 220, 0.12)
    Note over App,Map: Lookup over the joined network. The portal lets the map server through before login
    App->>AP: POST /v1/query?c (accuracy radius)
    AP->>Map: forwarded
    Map-->>App: Certificates + proofs (if unreachable: the saved answer)
    end

    Note over App: Judge every page: a primary domain with its key starts the session,<br/>then only that certificate's domains. Unknown domain or key = conflict
    App->>U: Verdict on the status card, or a full-screen warning on a conflict
    Note over U,Portal: The user logs in through Android's sign-in page, not through GECKOGuard
```

On the evil twin (Router B), the chain ends at a domain or key that the SSID's
registration doesn't list, and since the SSID belongs to one operator, the user
sees the warning.

### Enterprise network, cold start

The user taps `eduroam-lab`, and no saved answer covers it. Phase 1 joins with
the public identity to fetch the registration and the realm record; phase 2
joins with the user's account, pinned to the verified server.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as GECKOGuard
    participant Store as Local store
    participant OS as Android WiFi
    participant AP as Access point
    participant SPR as Site RADIUS
    participant Home as Home RADIUS<br/>(uni-wipkingen.ch)
    participant Map as Map server
    participant Realm as Realm-record server

    U->>App: Tap eduroam-lab
    App->>Store: Saved answer that covers this network?
    Store-->>App: None

    rect rgba(70, 130, 220, 0.12)
    Note over App,Realm: Phase 1: onboarding with the public identity. Nothing secret is sent
    App->>OS: requestNetwork: SSID + BSSID, PEAP-MSCHAPv2, fetch@gecko.ch / gecko,<br/>onboarding CA, server name onboard.gecko.ch
    OS->>U: Approval dialog
    U->>OS: Allow
    OS->>AP: Associate, EAPOL start
    AP->>SPR: Access-Request, outer identity fetch@gecko.ch
    SPR-->>OS: PEAP TLS: certificate for onboard.gecko.ch
    OS->>SPR: Inner MSCHAPv2 with the public password
    SPR-->>AP: Access-Accept, VLAN 99, Session-Timeout 60
    Note over AP: Walled garden: only the map and realm servers are reachable
    OS-->>App: onAvailable(onboarding network)

    App->>Map: POST /v1/query?c, bound to the onboarding network
    Map-->>App: Certificates + proofs + signed map head
    Note over App: Verify. Compare advertised security with the registration.<br/>Read the site: federation eduroam-lab, local realms (aaa)
    App->>Store: Saved accounts (identity and realm only)
    Store-->>App: pablo@uni-wipkingen.ch
    Note over App: Realm listed in aaa = local (pins from the GeoCert),<br/>otherwise a visitor of the site's federation (pins from a realm record)
    App->>Realm: GET /v1/realm/eduroam-lab/uni-wipkingen.ch
    Realm-->>App: SignedRealmRecord
    Note over App: Verify: signature (pinned realm key), federation, realm, expiry.<br/>Gives the pins: EAP method, CA certificate, server names, outer identity
    App->>OS: Release the onboarding network
    App->>Store: Save the realm record (signed bytes)
    end

    Note over App: Site conflict or invalid record: block with a warning. No fitting account:<br/>sign-in sheet. Several: ask once. One account with pins: proceed

    rect rgba(60, 170, 100, 0.14)
    Note over App,Home: Phase 2: the real account. The password is released only with authenticated pins
    App->>Store: Load the password (Keystore)
    App->>OS: addNetworkSuggestions: PEAP-MSCHAPv2, pablo@uni-wipkingen.ch,<br/>outer anonymous@uni-wipkingen.ch, pinned CA, server radius-service.uni-wipkingen.ch
    OS->>AP: Associate (Android's own network selection)
    AP->>SPR: Access-Request, outer anonymous@uni-wipkingen.ch
    SPR->>Home: Proxy by realm
    Home-->>OS: PEAP TLS: certificate for radius-service.uni-wipkingen.ch
    Note over OS: CA and server name must match the pins; otherwise the handshake<br/>stops here and the inner exchange is never sent
    OS->>Home: Inner MSCHAPv2 inside the TLS tunnel
    Home-->>SPR: Access-Accept
    SPR-->>AP: Access-Accept
    OS-->>App: Connected
    end

    App->>U: Connected with the pinned profile
    Note over OS,Home: EAP travels device to access point over EAPOL, then inside RADIUS. Drawn end to end for readability
```

### Enterprise network, warm start

A saved answer covers the network, so there is no onboarding session and the
public identity is never sent. This also works where onboarding isn't
supported, such as a regular eduroam access point.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant App as GECKOGuard
    participant Store as Local store
    participant OS as Android WiFi
    participant AP as Access point
    participant SPR as Site RADIUS
    participant Home as Home RADIUS

    U->>App: Tap eduroam-lab (or eduroam)
    App->>Store: Saved answer that covers this network?
    Store-->>App: Saved certificates for the SSID + saved realm records
    Note over App: Compare advertised security with the saved certificates. Match accounts
    alt Local account
        Note over App: Pins from the saved site certificate
    else Visitor with a saved realm record
        Note over App: Verify the saved record again: signature, federation, realm, expiry
    else Visitor without a saved record
        Note over App: Onboarding (cold start) where supported, otherwise the sign-in sheet
    end

    rect rgba(60, 170, 100, 0.14)
    Note over App,Home: Phase 2, as in the cold start
    App->>Store: Load the password
    App->>OS: addNetworkSuggestions: pinned CA + server name, real identity
    OS->>AP: Associate
    AP->>SPR: Access-Request, outer anonymous@realm
    SPR->>Home: Proxy by realm
    Home-->>OS: TLS certificate, checked against the pins
    OS->>Home: Inner exchange
    Home-->>OS: Accept (through the site RADIUS and the access point)
    OS-->>App: Connected
    end
    App->>U: Connected with the pinned profile
```

## Glossary

| Term | Meaning |
|---|---|
| GECKO | The geographic PKI: map servers that bind identities to areas, with verifiable answers |
| GeoCert | A GECKO certificate. Its core binds a domain to areas and a validity period; extensions say more. A WiFi network is the `wifi` extension |
| Map server | Answers what is registered at a place, with proofs against a signed map head |
| Signed map head | The map server's signature over the tree's root hash and time |
| Registration | The GeoCerts for a network at a place |
| Saved answer | The last verified lookup, used where and while it still applies |
| Operator | Whoever runs the network and registered it |
| Federation | A roaming federation such as eduroam or govroam; one value of `federation` |
| Realm | The part of a network access identifier after `@`, naming the user's home institution |
| Realm record | Signed by the home institution: which servers a realm uses within one federation |
| Onboarding | The session with the public identity that fetches registrations and realm records before any password is sent |
| Cold start / warm start | Without / with usable saved data at the place |
| Pins | The CA certificate, server name, EAP method and outer identity a profile is restricted to |
