# Realm records

A visitor on an enterprise network (say, an ETH student on eduroam at the
airport) needs to know which server checks their password. The site can't tell
them: it only registers servers for its own users, and a site that lies about a
visitor's home server is exactly the attack to stop. So the home servers come
from a different source, a realm record in the map.

## Who registers them

Each federation has a registration authority, for example SWITCH for eduroam in
Switzerland. The authority signs a record for every realm it serves, and
submits it to the map server.

The map server accepts a record only if:

- its authority is in the server's authorities file (`--authorities`) and is
  accredited for type `realm`;
- the record's federation is the authority's federation, and the realm is
  within its suffixes (`ch` covers `ch` and every realm ending in `.ch`, `.`
  covers all);
- the signature verifies and the record hasn't expired;
- the payload passes the checks below.

A realm can have one record per federation. The first authority to register a
realm in its federation holds that slot; only it can replace the record later.

```json
[
  {"id": "switch", "public_key": "MFkwEwYH...",
   "scopes": {"realm": {"federation": "eduroam", "realm_suffixes": ["ch", "li"]}}}
]
```

## Format

A record is a geopki named record of type `realm`, named after the realm:

```json
{
  "version": 1,
  "type": "realm",
  "name": "ethz.ch",
  "authority": "switch",
  "not_valid_before": "2026-12-14T12:00:00Z",
  "not_valid_after": "2027-12-14T12:00:00Z",
  "payload": {
    "version": 1,
    "realm": "ethz.ch",
    "federation": "eduroam",
    "display_name": "ETH Zurich",
    "support_url": "https://ethz.ch/eduroam",
    "eap_methods": [{"method": "peap", "phase2": ["mschapv2"]}],
    "outer_identity": "anonymous@ethz.ch",
    "servers": [{
      "names": ["radius-service.ethz.ch"],
      "ca_spki_sha256": ["db3yWQzH..."],
      "ca_certificates": ["MIIFfDCC..."]
    }]
  },
  "signature": "MEYCIQ..."
}
```

| Field | Meaning |
|---|---|
| `authority` | The id of the authority that signed the record |
| `not_valid_before` | Optional. The record is not used before this time |
| `not_valid_after` | Required. The map server drops the record at the first release after this |
| `signature` | ECDSA P-256 by the authority, over every other field (the payload exactly as written) |
| `payload.realm` | Must equal `name` |
| `payload.federation` | The federation the record is for |
| `payload.eap_methods` | At least one; the app picks the first it supports |
| `payload.outer_identity` | Optional. The anonymous identity to send outside the tunnel |
| `payload.servers` | At least one. Each needs `names` and `ca_certificates` |
| `servers[].pinned_spki_sha256` | Optional leaf key pins |
| `servers[].ca_spki_sha256` | Pins for CAs in `ca_certificates`. The app only installs a CA that is pinned here |

Unknown fields are rejected, by the server and by the app.

## Lookup

`GET /v1/named/realm/<realm>` returns every record stored under the realm (one
per federation), a proof that these are all of them, and the signed map head.
A realm without records gets a proof of absence.

The records sit in a sparse Merkle tree next to the certificate tree. Its root
is part of the signed map head from map version 3 on.

| | |
|---|---|
| Key | `SHA256(len(type) \|\| type \|\| name)` |
| Leaf | `SHA256(0x10 \|\| key \|\| record hashes, sorted)` |
| Inner node | `SHA256(0x11 \|\| left \|\| right)` |
| Empty leaf | `SHA256(0x12)` |

A record's hash is the SHA-256 of its bytes as submitted.

## How the app uses them

When a visitor's account meets a federation site, the app fetches the realm
once (in parallel for several accounts) and checks, in order:

1. the map head is version 3 and its signature verifies with the pinned server
   key;
2. the proof gives the signed named root, for exactly the records received;
3. the map head is in the server's consistency log, as for any lookup;
4. there is exactly one record for the site's federation;
5. the record is valid now (5 minutes of clock skew allowed for
   `not_valid_before`);
6. the payload is version 1, names the same realm and federation, has a method
   the app supports, and has servers with names and pinned CAs.

The app does not check the authority's signature. The map server did that on
insertion, and the app trusts the map server for it.

| Result | What the app does |
|---|---|
| Steps 1 to 3 fail | Treats it as an attack; no password is sent |
| No record for the federation | No pins; the account can't connect there |
| The map can't be reached | No pins; says so, and nothing is sent |
| Steps 5 or 6 fail | No pins; shows why |

The answer is saved as received and verified again before each use. It is
fetched again after a day and not used after 30 days.

## In the lab

The specs are in `lab/realm/records/<federation>/<realm>.json`, the authority
keys in `lab-secrets/named/`. The dashboard's **Sign and publish** signs and
submits them; see [lab/README.md](../lab/README.md#enterprise-eduroam-lab). By
hand, with geopki's `named-record` tool:

```bash
python3 lab/realm/named-payload.py lab/realm/records/eduroam-lab/uni-wipkingen.ch.json > payload.json
named-record sign -key lab-eduroam.key -authority lab-eduroam -type realm \
  -name uni-wipkingen.ch -payload payload.json -days 365 > record.json
named-record submit -address http://127.0.0.1:1234 record.json
curl -X POST "http://127.0.0.1:1234/v1/release?key=$CERT_INSERT_KEY"
```

`submit` needs the map's insertion key (`CERT_INSERT_KEY`).
