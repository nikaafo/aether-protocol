# proof-registry

Internet Evidence Layer: proof profiles, artifacts, attestations, RFC 3161
timestamps, a WORM store, an append-only Merkle log with **signed checkpoints**
and **transparency receipts**, and an **anchor hook** for an external log
(Rekor-shaped).

The action receipt is the payload; this service is the place that keeps it, 
attests it, timestamps it and **anchors a tree head** over the public artifacts.

## Endpoints

| Method | Path | Auth | What |
|---|---|---|---|
| GET | `/health` | public | liveness |
| GET | `/v1/profiles` | public | supported proof profiles |
| GET, POST | `/v1/proofs` | key | list / create an artifact |
| GET | `/v1/proofs/:id` | key | one artifact |
| POST | `/v1/proofs/:id/attest` | key | add an attestation |
| GET | `/v1/proofs/:id/verify` | key | verification report |
| POST | `/v1/proofs/:id/timestamp` | key | RFC 3161 timestamp |
| GET | `/v1/usage` | key | usage counters |
| GET | `/v1/registry` | public | public registry |
| GET | `/v1/registry/:id` | public | one registry item |
| POST | `/v1/verify` | public | verify by id |
| GET | `/v1/verify/:id` | public | public verification |
| **GET** | **`/v1/checkpoint`** | **public** | **the signed tree head** |
| **GET** | **`/v1/checkpoint/inclusion/:id`** | **public** | **the transparency receipt for one artifact** |

## Environment

| Variable | Meaning |
|---|---|
| `PLATFORM_ADDR` | bind address (default `127.0.0.1:8082`) |
| `PLATFORM_SIGNING_KEY` | 64-hex Ed25519 seed that signs checkpoints. **Absent → `/v1/checkpoint` is 503.** |
| `PLATFORM_SIGNING_KEY_ID` | key label (default `registry-2026`) |
| `ANCHOR_URL` | where a checkpoint is POSTed by the anchor hook (optional) |
| `PLATFORM_TSA_URL`, `PLATFORM_TSA_USER`, `PLATFORM_TSA_PASSWORD` | RFC 3161 TSA |
| `PLATFORM_WORM_BUCKET` | S3 bucket with Object Lock enabled (WORM) |

## Verify a checkpoint offline

1. `GET /v1/checkpoint` → `{ tree_size, root_hex, issued_at, key_id, signature }`.
2. Check the Ed25519 signature with the registry public key over the canonical
   JSON of the four fields (`tree_size`, `root_hex`, `issued_at`, `key_id`).
3. `GET /v1/checkpoint/inclusion/{artifact_id}` → `{ leaf_hash, inclusion, checkpoint }`.
4. Check: `hash_leaf(artifact.digest) == leaf_hash`, the checkpoint signature, and
   that the inclusion path reconstructs `root_hex`.

**The transparency receipt travels outside the action receipt** (spec §5.1), so
the action receipt's digest never changes when it is anchored.

## What is not built

- A **live** submission to a public Rekor instance: the adapter builds a
  `hashedrekord` entry and parses the response; the network call is untested.
- Persisting the Merkle log: leaves are the public artifact digests ordered by
  `id`, recomputed on each request.
