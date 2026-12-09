# Certificate density

How much does a WiFi lookup download once GECKO also holds certificates of
other types (shops, payment terminals, leases, …)? The map server must send
every certificate in the queried cells, or the phone could not tell a skipped
certificate from one an attacker withheld. Typed entries (map version 2) put
each certificate's type into the tree, so a WiFi lookup gets the full
certificates only of type `wifi` and one entry for every other certificate.

The thesis (appendix "Certificate Density") explains the assumptions. This
folder holds the simulation, the experiment that checks it against a real
geopki server, and the results.

## Files

| File | What it does |
|---|---|
| `density_sim.py` | Simulates the answer for a lookup: places businesses at random, builds the tree the way geopki does, queries it the way the app does |
| `make_certs.py` | Writes the same businesses as synthetic certificates (`out/`, git-ignored); WiFi ones are made from `lab/certs/` |
| `measure.py` | Queries a geopki server loaded with those certificates and prints measured vs. predicted |
| `results/` | Outputs, dated |

All three are Python standard library only. The throwaway server is
`lab/golden/stack.sh` (WSL, Docker, the lab's Trillian; port 1236). It
doesn't touch the demo server, and it refuses certificates whose ID doesn't
start with `synth-`.

## Running it

Simulation (seconds):

```
python lab/density/density_sim.py --runs 5 --gzip
python lab/density/density_sim.py --place rockefeller --radius 100 --runs 5 --gzip --k 8
```

Experiment (WSL, from the repository root; loading takes a few minutes):

```
python3 lab/density/make_certs.py --place zurich-centre
bash lab/golden/stack.sh up
bash lab/golden/stack.sh load lab/density/out/zurich-centre-r100-s1.json
python3 lab/density/measure.py lab/density/out/zurich-centre-r100-s1.json
bash lab/golden/stack.sh down
```

`GEOPKI_DIR` selects the geopki checkout the server is built from (default
`~/Thesis/geopki-typed`).

## Places

| Place | Businesses per km² | Source |
|---|---|---|
| `zurich-suburb` | 300 | OpenStreetMap |
| `zurich-centre` | 3,000 | OpenStreetMap, doubled for unmapped upper floors (estimate) |
| `midtown` | 6,000 | US Census, ZIP Business Patterns 2021 |
| `rockefeller` | 14,500 | US Census, ZIP Business Patterns 2021 (ZIP 10020) |
| `upper-bound` | 12,000 | older value for Rockefeller Center, kept for the 2026-10-27 results |

Each business holds k certificates (3 in Zürich, 4 in Manhattan, `--k` to
vary), and half of them run a registered WiFi network.

## Results

A 100 m lookup, transferred (gzip), measured on 2026-12-09
(`results/sizes-*.txt`):

| Place | All certificates | WiFi only | Ratio |
|---|---|---|---|
| Zürich centre | 0.76 MB | 0.12 MB | 16 % |
| Midtown | 1.99 MB | 0.27 MB | 14 % |

Simulated for Rockefeller Center (`results/density_sim-rockefeller-2026-12-09.txt`),
k = 2 to 8: all certificates 2.2–9.0 MB, WiFi only 0.55–0.95 MB.

The simulation predicts the returned certificates exactly and the tree within
about 2 %, slightly too high. It compresses more pessimistically than the
server (WiFi only: 0.18 vs. 0.12 MB in Zürich), so simulated sizes are upper
bounds.

## Limits

- Business counts, k and the WiFi share are inputs, not measurements.
- Certificates of other types have no format yet; they are 2.1 KB of random words.
- Businesses are random rectangles on random floors, not real buildings.
