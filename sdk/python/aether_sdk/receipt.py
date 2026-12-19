"""Aether Action Receipt v0.1 — canonical form, digest and offline verification.

Reference: ``spec/action-receipt-v0.1.md`` (profile of IETF SCITT signed
statements, expressible as a W3C Verifiable Credential).

Standard library only, so the verifier runs anywhere a CI job runs:

    python3 -m aether_sdk.receipt vectors            # conformance vectors
    python3 -m aether_sdk.receipt verify receipt.json
    python3 -m aether_sdk.receipt verify receipt.json --require-signature --public-key <64 hex>
    python3 -m aether_sdk.receipt canonical receipt.json
    python3 -m aether_sdk.receipt seal receipt.json  # add proof.hash

Digest scope (spec §3.1): the seven required members plus ``human_decision``,
``evidence_refs`` and ``ext``. ``issued_at``, ``proof`` and ``signature`` are
excluded, so the same action always produces the same digest.

Signature scope (spec §3.2): Ed25519 over the canonical **full** receipt minus
``signature``, so ``issued_at`` and ``proof`` are signed and a forger cannot move
the receipt in time. ``aether_sdk.ed25519`` is RFC 8032 on the standard library
(checked against the RFC test vectors), so offline verification needs no packages.
"""

import base64
import binascii
import hashlib
import json
import re
import sys
from pathlib import Path

from . import ed25519

SPEC = "aether-action-receipt/0.1"
SPEC_V02 = "aether-action-receipt/0.2"
SPEC_V03 = "aether-action-receipt/0.3"
SPEC_V04 = "aether-action-receipt/0.4"
SPEC_V10 = "aether-action-receipt/1.0"
# 0.2 and 0.3 add only `ext.*` members (and `ext` is never descended into);
# 0.4 adds `proof.canon`, which `_PROOF_KEYS` already allows. So the 0.1-family
# profile keys cover every legacy profile, and no member set needs a branch.
KNOWN_SPECS = (SPEC, SPEC_V02, SPEC_V03, SPEC_V04, SPEC_V10)

MAX_BYTES = 1 << 20  # 1 MiB: receipts are evidence, not payloads
MAX_JOURNAL = 1024

JOURNAL_STATUSES = (
    "Sent",
    "Acknowledged",
    "Executed",
    "Failed",
    "Recovered",
    "Escalated",
    "Denied",
)
TERMINAL_STATUSES = ("Executed", "Denied", "Escalated", "Failed", "Recovered")
VERDICTS = ("allow", "deny", "escalate")
EFFECTS = ("reversible", "irreversible")

DIGEST_EXCLUDED = ("issued_at", "proof", "signature")

# The canonicalisation this verifier implements; `proof.canon` names it.
CANONICAL_VERSION = "evidence-core/1"

_SHA256_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})$")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
# A scheme, then something, and no whitespace. Not an RFC 3986 parser: the profile
# needs "is this a URI at all". Mirrors `is_uri` in `evidence-core/src/check.rs`.
_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:\S+$")

# Identity methods this verifier can resolve. `did:key` is the recommended form;
# an unknown method is refused rather than guessed.
SUPPORTED_AGENT_ID_METHODS = ("did:key",)

# Required members, per profile, plus the members the frozen 1.x profile adds.
#
# The projection in `canonical_object` must be complete for the profile: an
# implementation that silently drops a defined member computes a different digest
# than one that keeps it, and the same receipt then has two digests. That is the
# defect `spec/action-receipt-v1.0.md` §5.1 exists to prevent.
_ACTOR_REQUIRED = ("agent", "org")
_INTENT_REQUIRED = ("action", "target", "amount_cents", "effect", "basis")
_POLICY_REQUIRED = ("id", "version", "verdict", "rule")
_JOURNAL_KEYS = ("agent", "attempt", "status", "reason")
_HUMAN_DECISION_KEYS = ("by", "at", "decision", "note")
_SIGNATURE_KEYS = ("alg", "key_id", "value")
_PROOF_KEYS = ("alg", "canon", "hash")

# `idempotency_key` is required in 0.1; in 1.0 either it or its hash must be
# present (spec §3.3), so the projection takes whichever is there.
_IDEMPOTENCY_KEY = "idempotency_key"
_IDEMPOTENCY_KEY_HASH = "idempotency_key_sha256"

_V10_ACTOR = ("agent_id", "agent_id_method")
_V10_INTENT = (_IDEMPOTENCY_KEY_HASH,)
_V10_POLICY = ("rule_id", "rule_text_sha256")
_V10_TOP = ("links",)
_LINKS_KEYS = ("delegation_sha256", "approval_sha256", "execution_sha256")

# Top-level members an action-receipt profile defines. `ext` is never descended
# into: it is the extension point and carries arbitrary JSON by design.
_TOP_BASE = (
    "spec",
    "task_id",
    "action_id",
    "actor",
    "intent",
    "policy",
    "journal",
    "issued_at",
    "proof",
    "human_decision",
    "evidence_refs",
    "signature",
    "ext",
)


class ReceiptError(ValueError):
    """Malformed receipt or unsupported version."""


class Problem:
    """One reason a receipt is not acceptable: a stable code plus free text.

    The code is the contract (`spec/errors-v1.md`); the message may be translated
    or reworded. A verifier that reports only prose cannot be compared with
    another one, which is why this SDK used to be `informational` in the
    conformance matrix instead of passing or failing.
    """

    __slots__ = ("code", "message", "path")

    def __init__(self, code, message, path=None):
        self.code = code
        self.message = message
        self.path = path

    def __str__(self):
        if self.path:
            return "%s at %s: %s" % (self.code, self.path, self.message)
        return "%s: %s" % (self.code, self.message)

    def __repr__(self):
        return "Problem(%r, %r)" % (self.code, self.message)

    def as_dict(self):
        out = {"code": self.code, "message": self.message}
        if self.path:
            out["path"] = self.path
        return out


# ─── canonicalization ────────────────────────────────────────────────────────


def canonical_json(value):
    """Deterministic JSON: sorted keys, no whitespace, UTF-8, integers unquoted.

    Receipts MUST NOT contain floating point numbers (§2.1), so the serializer
    never has to guess at number formatting.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _member(obj, key, required=True):
    value = obj.get(key)
    if value is None:
        if required:
            raise ReceiptError("missing required member %r" % key)
        return None
    return value


def _pick(obj, keys, where):
    if not isinstance(obj, dict):
        raise ReceiptError("%s MUST be a JSON object" % where)
    out = {}
    for key in keys:
        if key in obj and obj[key] is not None:
            out[key] = obj[key]
    missing = [key for key in keys if key not in out]
    if missing:
        raise ReceiptError("%s is missing %s" % (where, ", ".join(missing)))
    return out


def _profile_keys(spec):
    """Which members each profile requires, and which it merely allows.

    The two are separate because v1.0 makes the idempotency key optional and adds an
    alternative to it (spec §3.3). Treating "allowed" as "required" is how the first
    version of this port refused a perfectly valid v1.0 receipt.
    """
    v10 = spec == SPEC_V10
    return {
        "v10": v10,
        "top": _TOP_BASE + (_V10_TOP if v10 else ()),
        "actor": (_ACTOR_REQUIRED, _V10_ACTOR if v10 else ()),
        "intent": (
            _INTENT_REQUIRED + (() if v10 else (_IDEMPOTENCY_KEY,)),
            (_IDEMPOTENCY_KEY, _IDEMPOTENCY_KEY_HASH) if v10 else (),
        ),
        "policy": (_POLICY_REQUIRED, _V10_POLICY if v10 else ()),
    }


def _project(obj, required, optional, where):
    """Keep exactly the members the profile defines; demand the required ones."""
    if not isinstance(obj, dict):
        raise ReceiptError("%s MUST be a JSON object" % where)
    out = {}
    for key in required + optional:
        if key in obj and obj[key] is not None:
            out[key] = obj[key]
    missing = [key for key in required if key not in out]
    if missing:
        raise ReceiptError("%s is missing %s" % (where, ", ".join(missing)))
    return out


def _unknown_members(receipt, spec):
    """Every member the profile does not define, as JSON paths.

    Mirrors `check_known_members` in `evidence-core/src/check.rs`. Two
    implementations of v0.1 disagreed here — one digested an extra member, the
    other dropped it — so the rule is explicit in `spec/action-receipt-v1.0.md`
    §5.1 and this function is the Python side of it.
    """
    keys = _profile_keys(spec)
    v10 = keys["v10"]
    top = keys["top"]
    actor = keys["actor"][0] + keys["actor"][1]
    intent = keys["intent"][0] + keys["intent"][1]
    policy = keys["policy"][0] + keys["policy"][1]
    bad = ["$.%s" % key for key in sorted(receipt) if key not in top]

    nested = [
        ("actor", actor),
        ("intent", intent),
        ("policy", policy),
        ("human_decision", _HUMAN_DECISION_KEYS),
        ("proof", _PROOF_KEYS),
        ("signature", _SIGNATURE_KEYS),
    ]
    if v10:
        nested.append(("links", _LINKS_KEYS))
    for member, keys in nested:
        obj = receipt.get(member)
        if isinstance(obj, dict):
            bad += [
                "$.%s.%s" % (member, key) for key in sorted(obj) if key not in keys
            ]

    journal = receipt.get("journal")
    if isinstance(journal, list):
        for index, entry in enumerate(journal):
            if isinstance(entry, dict):
                bad += [
                    "$.journal[%d].%s" % (index, key)
                    for key in sorted(entry)
                    if key not in _JOURNAL_KEYS
                ]
    return bad


def canonical_object(receipt):
    """Project a receipt onto the closed schema of its profile (the digest scope).

    This is the *document minus the digest scope*, expressed as a closed schema —
    not a filter that quietly drops what it does not recognise. An undefined member
    is an error, so two implementations cannot compute two different digests for the
    same receipt. Vendor data that needs to be integrity-protected belongs in
    ``ext``, which is carried through untouched.
    """
    if not isinstance(receipt, dict):
        raise ReceiptError("receipt MUST be a JSON object")

    spec = receipt.get("spec")
    if spec not in KNOWN_SPECS:
        raise ReceiptError(
            "unsupported spec %r (this verifier implements %s)"
            % (spec, ", ".join(KNOWN_SPECS))
        )
    keys = _profile_keys(spec)
    v10 = keys["v10"]

    journal = _member(receipt, "journal")
    if not isinstance(journal, list):
        raise ReceiptError("journal MUST be an array")

    out = {
        "spec": spec,
        "task_id": _member(receipt, "task_id"),
        "action_id": _member(receipt, "action_id"),
        "actor": _project(
            _member(receipt, "actor"), keys["actor"][0], keys["actor"][1], "actor"
        ),
        "intent": _project(
            _member(receipt, "intent"), keys["intent"][0], keys["intent"][1], "intent"
        ),
        "policy": _project(
            _member(receipt, "policy"), keys["policy"][0], keys["policy"][1], "policy"
        ),
        "journal": [
            _project(entry, _JOURNAL_KEYS, (), "journal[%d]" % index)
            for index, entry in enumerate(journal)
        ],
    }

    human_decision = receipt.get("human_decision")
    if human_decision is not None:
        out["human_decision"] = _project(
            human_decision, ("by", "at", "decision"), ("note",), "human_decision"
        )

    evidence_refs = receipt.get("evidence_refs")
    if evidence_refs is not None:
        out["evidence_refs"] = evidence_refs

    if v10:
        links = receipt.get("links")
        if links is not None:
            out["links"] = _project(links, (), _LINKS_KEYS, "links")

    ext = receipt.get("ext")
    if ext is not None:
        out["ext"] = ext

    return out


def canonical_bytes(receipt):
    return canonical_json(canonical_object(receipt)).encode("utf-8")


def signable_object(receipt):
    """Что именно подписывает издатель (spec §4 шаг 4).

    Замкнутая схема **плюс** ``issued_at`` и ``proof``, минус ``signature``.
    Время и digest внутри подписи: иначе receipt можно «перенести» во времени
    или переуказать на другой digest, оставив подпись валидной.
    """
    out = canonical_object(receipt)
    issued_at = receipt.get("issued_at")
    if issued_at is not None:
        out["issued_at"] = issued_at
    proof = receipt.get("proof")
    if isinstance(proof, dict):
        out["proof"] = {"alg": proof.get("alg"), "hash": proof.get("hash")}
    return out


def signable_bytes(receipt):
    return canonical_json(signable_object(receipt)).encode("utf-8")


def digest(receipt):
    """``sha256`` over the canonical form, lowercase hex without a prefix."""
    return hashlib.sha256(canonical_bytes(receipt)).hexdigest()


# ─── verification ────────────────────────────────────────────────────────────


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_hash(value):
    match = _SHA256_RE.match(value or "")
    return match.group(1).lower() if match else None


def _check_shape(receipt, problems):
    """Structural checks that do not need the digest.

    Every problem carries a code from `spec/errors-v1.md`. Where the list has no
    code for a defect — a missing required string, a wrong type — the closest code
    is used and the message says what is actually wrong. Inventing a code would put
    a value in the list that no other implementation reports.
    """

    def problem(code, message, path=None):
        problems.append(Problem(code, message, path))

    spec = receipt.get("spec")
    if spec is None:
        problem("E_SPEC_MISSING", "a receipt must name its profile in `spec`")
    elif spec not in KNOWN_SPECS:
        problem(
            "E_SPEC_UNSUPPORTED",
            "unsupported spec %r (this verifier implements %s)"
            % (spec, ", ".join(KNOWN_SPECS)),
        )
    else:
        for path in _unknown_members(receipt, spec):
            problem(
                "E_MEMBER_UNKNOWN",
                "%s is not defined by this profile; put it in `ext`" % path,
                path,
            )
    v10 = spec == SPEC_V10

    if not _is_int(receipt.get("task_id")) or receipt.get("task_id") < 0:
        problem("E_CANON_INT_RANGE", "task_id MUST be a non-negative integer")

    action_id = receipt.get("action_id")
    if not isinstance(action_id, str) or not action_id.strip():
        problem("E_JSON_INVALID", "action_id MUST be a non-empty string")

    actor = receipt.get("actor")
    if not isinstance(actor, dict) or not all(
        isinstance(actor.get(key), str) and actor.get(key) for key in _ACTOR_REQUIRED
    ):
        problem("E_JSON_INVALID", "actor MUST contain non-empty agent and org strings")
    elif v10:
        agent_id = actor.get("agent_id")
        if agent_id is not None and not _URI_RE.match(str(agent_id)):
            problem("E_ACTOR_ID", "actor.agent_id must be a URI", "$.actor.agent_id")
        method = actor.get("agent_id_method")
        if isinstance(method, str) and method not in SUPPORTED_AGENT_ID_METHODS:
            problem(
                "E_ACTOR_METHOD_UNSUPPORTED",
                "unsupported agent id method %r" % method,
                "$.actor.agent_id_method",
            )

    intent = receipt.get("intent")
    if not isinstance(intent, dict):
        problem("E_JSON_INVALID", "intent MUST be an object")
    else:
        if not isinstance(intent.get("action"), str) or not intent.get("action"):
            problem("E_JSON_INVALID", "intent.action MUST be a non-empty string")
        if not isinstance(intent.get("target"), str) or not intent.get("target"):
            problem("E_JSON_INVALID", "intent.target MUST be a non-empty string")
        amount = intent.get("amount_cents")
        if not _is_int(amount) or amount < 0:
            problem(
                "E_CANON_INT_RANGE", "intent.amount_cents MUST be a non-negative integer"
            )
        if intent.get("effect") not in EFFECTS:
            problem("E_JSON_INVALID", "intent.effect MUST be one of %s" % (EFFECTS,))
        basis = intent.get("basis")
        if not isinstance(basis, list) or not all(
            isinstance(item, str) for item in basis
        ):
            problem("E_JSON_INVALID", "intent.basis MUST be an array of strings")
        key = intent.get(_IDEMPOTENCY_KEY)
        key_hash = intent.get(_IDEMPOTENCY_KEY_HASH)
        if v10:
            has_key = isinstance(key, str) and key.strip()
            has_hash = isinstance(key_hash, str) and key_hash.strip()
            if not has_key and not has_hash:
                problem(
                    "E_INTENT_KEY_MISSING",
                    "one of idempotency_key or idempotency_key_sha256 is required",
                    "$.intent",
                )
            if isinstance(key_hash, str) and _normalize_hash(key_hash) is None:
                problem(
                    "E_INTENT_KEY_HASH",
                    "the idempotency key hash must be 64 hex characters",
                    "$.intent.%s" % _IDEMPOTENCY_KEY_HASH,
                )
        elif not isinstance(key, str) or not key.strip():
            problem(
                "E_JSON_INVALID", "intent.idempotency_key MUST be a non-empty string"
            )

    policy = receipt.get("policy")
    if not isinstance(policy, dict):
        problem("E_JSON_INVALID", "policy MUST be an object")
    else:
        for key in _POLICY_REQUIRED:
            if not isinstance(policy.get(key), str) or not policy.get(key):
                problem("E_JSON_INVALID", "policy.%s MUST be a non-empty string" % key)
        if policy.get("verdict") not in VERDICTS:
            problem("E_JSON_INVALID", "policy.verdict MUST be one of %s" % (VERDICTS,))
        if v10:
            rule_hash = policy.get("rule_text_sha256")
            if isinstance(rule_hash, str) and _normalize_hash(rule_hash) is None:
                problem(
                    "E_POLICY_RULE_HASH",
                    "the rule text hash must be 64 hex characters",
                    "$.policy.rule_text_sha256",
                )

    journal = receipt.get("journal")
    if not isinstance(journal, list) or not journal:
        problem("E_JSON_INVALID", "journal MUST be a non-empty array")
    elif len(journal) > MAX_JOURNAL:
        problem("E_LIMIT_SIZE", "journal exceeds %d entries" % MAX_JOURNAL)
    else:
        for index, entry in enumerate(journal):
            where = "journal[%d]" % index
            if not isinstance(entry, dict):
                problem("E_JSON_INVALID", "%s MUST be an object" % where)
                continue
            if not _is_int(entry.get("agent")) or entry.get("agent") < 0:
                problem(
                    "E_CANON_INT_RANGE", "%s.agent MUST be a non-negative integer" % where
                )
            if not _is_int(entry.get("attempt")) or entry.get("attempt") < 1:
                problem(
                    "E_CANON_INT_RANGE", "%s.attempt MUST be an integer >= 1" % where
                )
            if entry.get("status") not in JOURNAL_STATUSES:
                problem(
                    "E_JSON_INVALID", "%s.status MUST be one of %s" % (where, JOURNAL_STATUSES)
                )
            if not isinstance(entry.get("reason"), str):
                problem("E_JSON_INVALID", "%s.reason MUST be a string" % where)
        last = journal[-1]
        if isinstance(last, dict) and last.get("status") not in TERMINAL_STATUSES:
            problem(
                "E_JSON_INVALID",
                "last journal entry MUST be terminal (%s), got %r"
                % (", ".join(TERMINAL_STATUSES), last.get("status")),
            )

    if v10 and isinstance(receipt.get("links"), dict):
        for name, value in sorted(receipt["links"].items()):
            if not isinstance(value, str) or _normalize_hash(value) is None:
                problem(
                    "E_LINKS_MISMATCH",
                    "a link must be a 64-hex-digit digest of the referenced artifact",
                    "$.links.%s" % name,
                )

    issued_at = receipt.get("issued_at")
    if issued_at is not None and (
        not isinstance(issued_at, str) or not _RFC3339_RE.match(issued_at)
    ):
        problem("E_JSON_INVALID", "issued_at MUST be an RFC 3339 timestamp")


def _check_signature(receipt, problems, require_signature, expected_key_id=None):
    signature = receipt.get("signature")
    if signature is None:
        if require_signature:
            problems.append(
                Problem("E_SIG_MISSING", "signature is required but the receipt is unsigned")
            )
        return
    if not isinstance(signature, dict):
        problems.append(Problem("E_SIG_MISSING", "signature MUST be an object"))
        return
    for key in _SIGNATURE_KEYS:
        if not isinstance(signature.get(key), str) or not signature.get(key):
            problems.append(
                Problem("E_SIG_INVALID", "signature.%s MUST be a non-empty string" % key)
            )
    if signature.get("alg") != "ed25519":
        problems.append(
            Problem(
                "E_SIG_ALG",
                "signature.alg MUST be 'ed25519', got %r" % signature.get("alg"),
            )
        )
    if expected_key_id is not None and signature.get("key_id") != expected_key_id:
        problems.append(
            Problem(
                "E_KEY_MISMATCH",
                "signature.key_id %r is not the expected issuer %r"
                % (signature.get("key_id"), expected_key_id),
            )
        )
    value = signature.get("value")
    if isinstance(value, str):
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            problems.append(Problem("E_SIG_INVALID", "signature.value MUST be base64"))
        else:
            if len(raw) != 64:
                problems.append(
                    Problem(
                        "E_SIG_INVALID",
                        "signature.value MUST decode to 64 bytes, got %d" % len(raw),
                    )
                )

def _public_key_bytes(public_key):
    if public_key is None:
        return None
    if isinstance(public_key, (bytes, bytearray)):
        if len(public_key) != 32:
            raise ValueError("public key must be 32 bytes, got %d" % len(public_key))
        return bytes(public_key)
    return ed25519.public_key_from_hex(public_key)


def _verify_signature_crypto(receipt, problems, public_key):
    """Ed25519-проверка (spec §4 шаг 4). Без ключа — честная проблема, не «ок»."""
    signature = receipt.get("signature")
    if not isinstance(signature, dict) or signature.get("alg") != "ed25519":
        return
    try:
        raw = base64.b64decode(signature.get("value") or "", validate=True)
    except (binascii.Error, ValueError):
        return  # структурная проверка уже пожаловалась
    if len(raw) != 64:
        return

    try:
        message = signable_bytes(receipt)
    except ReceiptError as error:
        problems.append(Problem("E_JSON_INVALID", str(error)))
        return

    if public_key is None:
        problems.append(
            Problem(
                "E_KEY_UNKNOWN",
                "signature is present but no issuer public key was provided: "
                "it cannot be verified offline (pass --public-key / public_key=...)",
            )
        )
        return
    try:
        key = _public_key_bytes(public_key)
    except ValueError as error:
        problems.append(Problem("E_KEY_UNKNOWN", "public key is invalid: %s" % error))
        return
    if not ed25519.verify(key, message, raw):
        problems.append(
            Problem(
                "E_SIG_INVALID",
                "signature does not verify against the issuer public key",
            )
        )


def sign_receipt(receipt, seed, key_id):
    """Подписать receipt: возвращает ``(signed_receipt, public_key_hex)``.

    ``seed`` — 32 байта (Ed25519). Если ``proof`` отсутствует, он сначала
    считается: подпись покрывает ``proof``, поэтому порядок важен.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ReceiptError("seed must be 32 bytes")
    signed = dict(receipt)
    proof = signed.get("proof")
    if not isinstance(proof, dict):
        signed["proof"] = {"alg": "sha256", "hash": digest(signed)}
    public, signature = ed25519.sign(bytes(seed), signable_bytes(signed))
    signed["signature"] = {
        "alg": "ed25519",
        "key_id": key_id,
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return signed, public.hex()


def _check_canonical(value, problems, path="$", depth=0):
    """The canonical rules of `spec/errors-v1.md`, over the parsed document.

    Rust applies these while canonicalising; Python has to walk the value, because
    `json.dumps` is happy with a float and with a key that is not ASCII.
    """
    if depth > 64:
        problems.append(Problem("E_LIMIT_DEPTH", "nesting deeper than 64 levels", path))
        return
    if isinstance(value, bool):
        return
    if isinstance(value, float):
        problems.append(
            Problem(
                "E_CANON_FLOAT",
                "floating point numbers are invalid in receipts (money is integer cents)",
                path,
            )
        )
        return
    if isinstance(value, int):
        if abs(value) > 9007199254740991:
            problems.append(
                Problem(
                    "E_CANON_INT_RANGE",
                    "integer outside the safe range ±(2^53 − 1)",
                    path,
                )
            )
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not key.isascii():
                problems.append(
                    Problem("E_CANON_NON_ASCII", "object keys must be ASCII", path)
                )
            _check_canonical(item, problems, "%s.%s" % (path, key), depth + 1)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_canonical(item, problems, "%s[%d]" % (path, index), depth + 1)


def verify_coded(receipt, require_signature=False, public_key=None, expected_key_id=None):
    """Return a list of `Problem` (stable code + message). Empty means it verifies.

    This is the function a conformance run compares against `expect.errors`: the
    codes are the contract (`spec/errors-v1.md`), so two implementations can be
    checked against each other. `verify_receipt` returns the same problems as
    strings for callers that predate codes.
    """
    problems = []
    # Canonical rules first, and on any JSON value: a document that is not an object
    # at all can still be too deep, and "not an object" is not the only defect it has.
    _check_canonical(receipt, problems)

    if not isinstance(receipt, dict):
        problems.append(Problem("E_JSON_INVALID", "receipt MUST be a JSON object"))
        return problems

    try:
        encoded = canonical_json(receipt).encode("utf-8")
    except (ReceiptError, ValueError) as error:
        problems.append(Problem("E_JSON_INVALID", str(error)))
        return problems
    if len(encoded) > MAX_BYTES:
        problems.append(Problem("E_LIMIT_SIZE", "receipt exceeds %d bytes" % MAX_BYTES))
        return problems

    _check_shape(receipt, problems)
    _check_signature(receipt, problems, require_signature, expected_key_id)
    _verify_signature_crypto(receipt, problems, public_key)

    proof = receipt.get("proof")
    if not isinstance(proof, dict):
        problems.append(
            Problem("E_PROOF_MISSING", "proof is missing: an unsealed receipt cannot be verified")
        )
        return problems
    if proof.get("alg") != "sha256":
        problems.append(
            Problem("E_PROOF_ALG", "proof.alg MUST be 'sha256', got %r" % proof.get("alg"))
        )
        return problems
    canon = proof.get("canon")
    if canon is not None and canon != CANONICAL_VERSION:
        problems.append(
            Problem(
                "E_PROOF_CANON",
                "proof.canon %r is not %s" % (canon, CANONICAL_VERSION),
            )
        )

    stored = _normalize_hash(proof.get("hash"))
    if stored is None:
        problems.append(
            Problem("E_PROOF_HASH", "proof.hash MUST be 64 hex digits (0x prefix optional)")
        )
        return problems

    try:
        computed = digest(receipt)
    except ReceiptError as error:
        message = str(error)
        code = "E_MEMBER_UNKNOWN" if "does not define" in message else "E_JSON_INVALID"
        problems.append(Problem(code, message))
        return problems

    if computed != stored:
        problems.append(
            Problem(
                "E_DIGEST_MISMATCH",
                "digest mismatch: proof.hash=%s recomputed=%s "
                "(the receipt changed after issuance)" % (stored, computed),
            )
        )
    return problems


def verify_receipt(receipt, require_signature=False, public_key=None, expected_key_id=None):
    """Return a list of problem strings. An empty list means the receipt verifies.

    Kept for callers that predate stable codes; new code should use
    `verify_coded`, which returns `Problem` objects carrying the code from
    `spec/errors-v1.md`. Pass ``public_key`` (32 bytes or 64 hex chars) to verify
    the signature cryptographically: without it a signed receipt is reported as a
    problem, because a verifier that cannot check a signature must not claim the
    receipt is authentic.
    """
    return [
        str(problem)
        for problem in verify_coded(
            receipt,
            require_signature=require_signature,
            public_key=public_key,
            expected_key_id=expected_key_id,
        )
    ]


def is_valid(receipt, require_signature=False, public_key=None):
    return not verify_receipt(
        receipt, require_signature=require_signature, public_key=public_key
    )


def seal(receipt):
    """Return a copy of the receipt with ``proof`` set. ``issued_at`` is kept."""
    sealed = dict(receipt)
    sealed["proof"] = {"alg": "sha256", "hash": digest(receipt)}
    return sealed


# ─── conformance vectors ─────────────────────────────────────────────────────


def default_vector_dir():
    return Path(__file__).resolve().parents[3] / "spec" / "vectors" / "action-receipt"


def load_vectors(directory=None):
    directory = Path(directory) if directory else default_vector_dir()
    if not directory.is_dir():
        raise ReceiptError("vector directory not found: %s" % directory)
    vectors = []
    for path in sorted(directory.glob("*.json")):
        with path.open(encoding="utf-8") as handle:
            vector = json.load(handle)
        vector["_path"] = str(path)
        vectors.append(vector)
    if not vectors:
        raise ReceiptError("no vectors in %s" % directory)
    return vectors


def check_vector(vector):
    """Return a list of problems for one conformance vector."""
    path = vector.get("_path", "<vector>")
    receipt = vector.get("receipt")
    if not isinstance(receipt, dict):
        return ["%s: missing 'receipt'" % path]

    try:
        canonical = canonical_json(canonical_object(receipt))
    except ReceiptError as error:
        return ["%s: %s" % (path, error)]

    problems = []
    expected_canonical = vector.get("canonical")
    if expected_canonical is not None and canonical != expected_canonical:
        problems.append(
            "%s: canonical form differs\n  expected: %s\n  computed: %s"
            % (path, expected_canonical, canonical)
        )

    computed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    expected = _normalize_hash(vector.get("sha256"))
    if expected != computed:
        problems.append(
            "%s: sha256 mismatch\n  expected: %s\n  computed: %s"
            % (path, vector.get("sha256"), computed)
        )

    problems.extend(
        "%s: %s" % (path, problem) for problem in verify_receipt(seal(receipt))
    )
    return problems


def vector_spec(vector):
    """Spec string of a conformance vector (`vector["receipt"]["spec"]`)."""
    receipt = vector.get("receipt")
    return receipt.get("spec") if isinstance(receipt, dict) else None


def run_vectors(directory=None):
    """Check every conformance vector this verifier implements.

    The Python verifier implements ``aether-action-receipt/0.1`` only: v0.2–v0.4
    vectors are Rust-only by design (docs/START-HERE.md §1/§3), so they are
    reported as ``skipped`` instead of failing the suite.

    Returns ``(checked_vectors, problems, skipped)`` where ``skipped`` is a list
    of ``(path, spec)`` pairs for vectors of another spec version.
    """
    checked = []
    problems = []
    skipped = []
    for vector in load_vectors(directory):
        spec = vector_spec(vector)
        if spec not in KNOWN_SPECS:
            skipped.append((vector.get("_path", "<vector>"), spec))
            continue
        checked.append(vector)
        problems.extend(check_vector(vector))
    return checked, problems, skipped


# ─── CLI ─────────────────────────────────────────────────────────────────────


def _read_json(path):
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise ReceiptError("%s exceeds %d bytes" % (path, MAX_BYTES))
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def _receipt_files(targets):
    files = []
    for target in targets:
        path = Path(target)
        if path.is_dir():
            files.extend(sorted(path.glob("**/*.json")))
        elif path.is_file():
            files.append(path)
        else:
            raise ReceiptError("no such file or directory: %s" % path)
    return files


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0

    command, args = argv[0], argv[1:]

    # `--public-key <hex>` / `--public-key=<hex>`: значение, а не только флаг.
    public_key = None
    if "--public-key" in args:
        index = args.index("--public-key")
        if index + 1 >= len(args):
            print("error: --public-key needs 64 hex characters", file=sys.stderr)
            return 2
        public_key = args[index + 1]
        args = args[:index] + args[index + 2:]
    else:
        for arg in args:
            if arg.startswith("--public-key="):
                public_key = arg.split("=", 1)[1]
                args = [item for item in args if item != arg]

    flags = {arg for arg in args if arg.startswith("--")}
    positional = [arg for arg in args if not arg.startswith("--")]

    if command == "vectors":
        directory = positional[0] if positional else None
        try:
            vectors, problems, skipped = run_vectors(directory)
        except ReceiptError as error:
            print("error: %s" % error, file=sys.stderr)
            return 2
        for vector in vectors:
            marker = "ok" if check_vector(vector) == [] else "FAIL"
            print("%-4s %s" % (marker, vector.get("_path")))
        for path, spec in skipped:
            print("skipping %s (spec %s — Rust-only in this repo)" % (path, spec))
        for problem in problems:
            print(problem, file=sys.stderr)
        print(
            "conformance: %d vector(s), %d problem(s), %d skipped (other spec)"
            % (len(vectors), len(problems), len(skipped))
        )
        return 0 if not problems else 1

    if command in ("verify", "seal", "canonical"):
        if not positional:
            print("error: %s needs at least one receipt path" % command, file=sys.stderr)
            return 2
        try:
            files = _receipt_files(positional)
        except ReceiptError as error:
            print("error: %s" % error, file=sys.stderr)
            return 2
        if not files:
            print("error: no receipts found", file=sys.stderr)
            return 2

        failed = 0
        for path in files:
            try:
                receipt = _read_json(path)
            except (OSError, ValueError) as error:
                print("FAIL %s: %s" % (path, error), file=sys.stderr)
                failed += 1
                continue

            if command == "canonical":
                try:
                    print(canonical_json(canonical_object(receipt)))
                except ReceiptError as error:
                    print("FAIL %s: %s" % (path, error), file=sys.stderr)
                    failed += 1
                continue

            if command == "seal":
                try:
                    print(canonical_json(seal(receipt)))
                except ReceiptError as error:
                    print("FAIL %s: %s" % (path, error), file=sys.stderr)
                    failed += 1
                continue

            problems = verify_receipt(
                receipt,
                require_signature="--require-signature" in flags,
                public_key=public_key,
            )
            if problems:
                failed += 1
                for problem in problems:
                    print("FAIL %s: %s" % (path, problem), file=sys.stderr)
            else:
                print("OK   %s" % path)
        return 0 if failed == 0 else 1

    print(
        "error: unknown command %r (vectors|verify|seal|canonical)" % command,
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
