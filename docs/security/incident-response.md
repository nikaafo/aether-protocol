# Incident response — one page

> Keep this file printed or open: during an incident there is no time to read.
> Default roles in a pilot: **IC** (incident commander) — the founder, **Ops** — the engineer on
> call, **Comms** — the person who talks to the customer.

## 0. Classification (30 seconds)

| Class | Signal | First-action SLA |
| --- | --- | --- |
| **SEV1** | A leak of `CONTROL_API_KEYS`, a signing key or a customer database; a tampered journal; an action executed without a verdict | 15 minutes |
| **SEV2** | Anonymous access to the control plane on the network, a rate-limit bypass, mass 401/429 from legitimate agents | 1 hour |
| **SEV3** | One agent or one tenant degraded, false `deny` | 4 hours |

## 1. Detect — what already makes noise

- Bursts of `401`/`403` on `/v1/actions` — an attempt without a key, or a spoofed `orgId` (in apikey
  mode this is the only entrance; the logs show `auth_mode=apikey`).
- `429` from one tenant while its neighbours are healthy — abuse, or a leaked key.
- `gitleaks` in CI or pre-commit — the secret is already in a commit; treat it as compromised.
- `cargo test --workspace` or `conformance` red on receipts — the verifier implementations disagree,
  and the evidence no longer adds up.
- Backups: a failed restore drill (quarterly, see §5).

## 2. Contain (first 60 minutes)

1. **Isolate**: stop the service or remove the route from the load balancer; `CONTROL_ADDR=127.0.0.1:8081`
   is a temporary fuse (fail-closed refuses to start on `0.0.0.0` without auth).
2. **Revoke keys**: delete the entry from `CONTROL_API_KEYS`, restart (keys are read at startup), then
   issue a new one with `openssl rand -hex 24`.
3. **Preserve evidence BEFORE cleaning**: `docker logs`, `/tmp/control.log`, a dump of the journal and
   receipt tables. Do not overwrite the journal.
4. **Record the timeline**: detection time, isolation time, what exactly was changed. It goes into the
   postmortem and, if needed, into the customer notification.

## 3. Rotate (in priority order)

| Secret | How to rotate | How to check |
| --- | --- | --- |
| `CONTROL_API_KEYS` | New key → give it to the agent → remove the old one | `curl` with the new key = 200, with the old one = 401 |
| `AETHER_CLOUD_ADMIN_KEY` / `SIGNING_KEY` | New `openssl rand -hex 32`; reissue licences | `cargo test -p aether-cloud` |
| GitHub/CI tokens | Revoke in settings, issue a new fine-grained token | CI is green without the old token |
| Edge TLS keys | Reissue, deploy, revoke the old certificate | `curl -v https://edge` shows the new fingerprint |
| Receipt signing keys | Reissue at the customer; new receipts get the new `signature` | `--require-signature` passes |

Rule: **the new secret works first, then the old one is removed** — otherwise you create a SEV2 with
your own rotation.

## 4. Notify

- **Customer (SEV1, if their data is affected):** within **72 hours** of confirmation (GDPR art. 33),
  in the language of the contract/DPA.
- Content: what happened, which data was affected, what has been done, what the customer should do, and
  a contact. No guesses about the culprit.
- Internally: a short update every 60 minutes until the incident is closed.

## 5. Recover + postmortem (within 5 business days)

1. Restore traffic, check `/health`, and run one real `action → execute → receipt`
   (`curl /v1/receipts/verify` → `valid: true`).
2. **Restore drill**: restore a backup in a separate environment and prove that the receipts from it
   verify. An unrestored backup is no backup.
3. Blameless postmortem: the timeline, what worked, what did not, **one** new control (a test or a
   gate) — and a link to it from this file.
4. Update `docs/security/threat-model.md`: the scenario, if it was missing; the residual risk, if it
   changed.

## 6. Hygiene that makes this runbook unnecessary

- 2FA/passkey on GitHub, email and the registrar; a separate key for CI only.
- Push protection and secret scanning enabled in the repository settings.
- `git config core.hooksPath .githooks` locally (pre-commit gitleaks).
- Branch protection on `main`: review, status checks, no force-push.
- A release is built from a tag with a verified `Cargo.lock`/`package-lock.json`.
