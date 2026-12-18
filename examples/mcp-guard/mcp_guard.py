"""COAZ-MCP enforcement point for an AuthZEN PDP (the PEP half of the binding).

Reference: COAZ-MCP Draft 1, OpenID AuthZEN Working Group, 2026-02-13 —
<https://openid.github.io/authzen/authzen-coaz-mcp-binding-1_0.html>.

What this is: a small, dependency-free PEP you drop into an MCP gateway or an
MCP server in front of `tools/call`. It turns the JSON-RPC message into an
AuthZEN Access Evaluation request exactly as the binding's default mapping
prescribes, sends it to the PDP, and fails closed.

What this is **not**: an MCP transport. There is no JSON-RPC socket, no SSE, no
session handling — those belong to the gateway. The guard consumes one decoded
message and returns one decision.

Scope, stated honestly (all deviations fail closed):

* default mappings for `tools/list`, `tools/call`, `resources/list`,
  `resources/read`. The remaining default mappings in §7.2–7.6 (prompts,
  completion, logging, tasks) are **not** implemented here: those methods are
  denied with a mapping error instead of being guessed.
* declared mappings via `x-authzen-mapping` in `inputSchema`, both the
  `evaluation` and the `evaluations` envelope.
* a deliberately small CEL subset: `$token.<claim>`, `$token.?<claim>`,
  `$params.<path>`, `$params.arguments["<key>"]`, and literals (`$$` escapes a
  leading `$`). Anything else — arithmetic, comparison, function calls — is a
  mapping error. Supporting a real CEL engine is the gateway's job; supporting
  "close enough" silently is how a PEP starts allowing things it cannot explain.
* pass-through: `ping` and `notifications/*` (§7.7). Every other unknown method
  is denied (§7.8), so a future MCP method cannot bypass authorization.

Run it offline against a fixture (no network, prints the AuthZEN request):

    python3 examples/mcp-guard/mcp_guard.py --offline \
        --token examples/mcp-guard/fixtures/token.json \
        --tools examples/mcp-guard/fixtures/tools.json \
        --message examples/mcp-guard/fixtures/tools_call_refund.json

Run it against a live `aether-control`:

    python3 examples/mcp-guard/mcp_guard.py \
        --pdp http://127.0.0.1:8081 --api-key "$CONTROL_KEY" \
        --token examples/mcp-guard/fixtures/token.json \
        --tools examples/mcp-guard/fixtures/tools.json \
        --message examples/mcp-guard/fixtures/tools_call_refund.json

Exit codes: 0 allowed, 1 denied (including escalate), 2 mapping or PDP error.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

JSONRPC = "2.0"

# COAZ §10: mapping errors, denials and PDP failures have distinct JSON-RPC codes.
CODE_INVALID_PARAMS = -32602
CODE_DENIED = -32001
CODE_INTERNAL = -32603

PASS_THROUGH_PREFIXES = ("notifications/",)
PASS_THROUGH_METHODS = {"ping"}

DEFAULT_MAPPINGS: dict[str, dict[str, Any]] = {
    # §7.1 Tools
    "tools/list": {
        "evaluation": {
            "subject": {"type": "identity", "id": "$token.sub"},
            "context": {"agent": "$token.?client_id"},
            "action": {"name": "tools/list"},
            "resource": {"type": "mcp_server", "id": "$token.aud"},
        }
    },
    "tools/call": {
        "evaluation": {
            "subject": {"type": "identity", "id": "$token.sub"},
            "context": {"agent": "$token.?client_id"},
            "action": {"name": "tools/call"},
            "resource": {"type": "tool", "id": "$params.name"},
        }
    },
    # §7.2 Resources
    "resources/list": {
        "evaluation": {
            "subject": {"type": "identity", "id": "$token.sub"},
            "context": {"agent": "$token.?client_id"},
            "action": {"name": "resources/list"},
            "resource": {"type": "mcp_server", "id": "$token.aud"},
        }
    },
    "resources/read": {
        "evaluation": {
            "subject": {"type": "identity", "id": "$token.sub"},
            "context": {"agent": "$token.?client_id"},
            "action": {"name": "resources/read"},
            "resource": {"type": "resource", "id": "$params.uri"},
        }
    },
}


class MappingError(Exception):
    """The AuthZEN request cannot be constructed. COAZ §10.1: code -32602."""


class PdpError(Exception):
    """The PDP is unreachable or answered something that is not a decision."""


class _Missing:
    """Sentinel for an optional expression whose field is absent (COAZ §4)."""


MISSING = _Missing()


# ---------------------------------------------------------------------------
# Resolving the mapping (COAZ §4: literals verbatim, `$`-prefixed values are
# expressions; `$token.?claim` omits the member when the claim is absent).
# ---------------------------------------------------------------------------


def _segments(path: str) -> list[tuple[Any, bool]]:
    """Split `a.b["c-d"]` into ((key, optional), ...).

    Rejects anything that is not a field path — `amount > 100` is a CEL
    expression this guard does not evaluate, and guessing would be worse than
    failing.
    """
    segments: list[tuple[Any, bool]] = []
    index = 0
    while index < len(path):
        char = path[index]
        if char == ".":
            index += 1
            continue
        if char == "[":
            end = path.find("]", index)
            if end == -1:
                raise MappingError(f"unterminated bracket in {path!r}")
            raw = path[index + 1 : end].strip()
            if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
                segments.append((raw[1:-1], False))
            else:
                try:
                    segments.append((int(raw), False))
                except ValueError as error:
                    raise MappingError(f"unsupported bracket index {raw!r}") from error
            index = end + 1
            continue

        end = index
        while end < len(path) and path[end] not in ".[]":
            end += 1
        segment = path[index:end]
        optional = segment.startswith("?")
        if optional:
            segment = segment[1:]
        if not segment or any(part.isspace() for part in segment):
            raise MappingError(
                f"{path!r} is not a field path; this guard supports only "
                "$token.<claim>, $token.?<claim> and $params.<path> "
                "(no CEL operators, no function calls)"
            )
        segments.append((segment, optional))
        index = end
    return segments


def _walk(value: Any, segments: list[tuple[Any, bool]], expression: str) -> Any:
    for key, optional in segments:
        if isinstance(value, dict) and key in value:
            value = value[key]
        elif isinstance(value, list) and isinstance(key, int) and 0 <= key < len(value):
            value = value[key]
        else:
            if optional:
                return MISSING
            raise MappingError(f"expression ${expression} references missing field {key!r}")
    return value


def resolve_expression(expression: str, params: dict, token: dict) -> Any:
    """Evaluate the supported subset. Anything else raises `MappingError`."""
    if expression.startswith("$$"):
        return expression[1:]

    body = expression[1:]
    root, dot, rest = body.partition(".")
    if not dot or not rest:
        raise MappingError(
            f"expression {expression!r} must select a field, e.g. $token.sub or $params.name"
        )
    roots = {"token": token, "params": params}
    if root not in roots:
        raise MappingError(
            f"unknown expression root {root!r} in {expression!r}; only token and params are in scope"
        )
    return _walk(roots[root], _segments(rest), body)


def resolve_template(template: Any, params: dict, token: dict) -> Any:
    if isinstance(template, dict):
        resolved = {}
        for key, value in template.items():
            item = resolve_template(value, params, token)
            if item is MISSING:
                continue  # optional selection omits the member (COAZ §4)
            resolved[key] = item
        return resolved
    if isinstance(template, list):
        return [
            item
            for item in (resolve_template(value, params, token) for value in template)
            if item is not MISSING
        ]
    if isinstance(template, str) and template.startswith("$"):
        return resolve_expression(template, params, token)
    return template


# ---------------------------------------------------------------------------
# Choosing the mapping (COAZ §6: `x-authzen-mapping` inside `inputSchema`)
# ---------------------------------------------------------------------------


def declared_mapping(tools: list[dict] | None, tool_name: str | None) -> dict | None:
    for tool in tools or []:
        if tool.get("name") != tool_name:
            continue
        schema = tool.get("inputSchema") or {}
        mapping = schema.get("x-authzen-mapping")
        if mapping is None:
            return None
        if not isinstance(mapping, dict):
            raise MappingError(f"x-authzen-mapping of {tool_name!r} must be a JSON object")
        return mapping
    return None


def envelope_of(mapping: dict) -> tuple[str, dict]:
    """A mapping is exactly one envelope: `evaluation` or `evaluations` (§5)."""
    keys = set(mapping)
    if keys == {"evaluation"} and isinstance(mapping["evaluation"], dict):
        return "evaluation", mapping["evaluation"]
    if keys == {"evaluations"} and isinstance(mapping["evaluations"], dict):
        return "evaluations", mapping["evaluations"]
    raise MappingError(
        "a COAZ mapping must have exactly one envelope key, 'evaluation' or "
        f"'evaluations'; got {sorted(keys)}"
    )


def mapping_for(message: dict, tools: list[dict] | None) -> dict:
    method = message.get("method")
    params = message.get("params") or {}
    if method == "tools/call":
        declared = declared_mapping(tools, params.get("name"))
        if declared is not None:
            return declared
    mapping = DEFAULT_MAPPINGS.get(method)
    if mapping is None:
        raise MappingError(
            f"method {method!r} has no mapping in this guard and is not pass-through; "
            "denying (COAZ-MCP §7.8)"
        )
    return mapping


# ---------------------------------------------------------------------------
# Building the request (COAZ §9 steps 4–7)
# ---------------------------------------------------------------------------


def _records(request: dict) -> bool:
    context = request.get("context")
    aether = context.get("aether") if isinstance(context, dict) else None
    return bool(isinstance(aether, dict) and aether.get("record") is True)


def _remember_subject(request: dict, subject_id: str) -> None:
    """Keep the COAZ subject in the evidence when the action is recorded.

    Aether's actor is the agent; it has no on-behalf-of field yet, so a recorded
    action carries the human identity in `intent.basis`, which the receipt
    digests. Documented in the README as this guard's convention, not a spec.
    """
    action = request.get("action")
    properties = action.get("properties") if isinstance(action, dict) else None
    if not isinstance(properties, dict):
        return
    basis = properties.setdefault("basis", [])
    if not isinstance(basis, list):
        raise MappingError("action.properties.basis must be an array to carry the subject")
    marker = f"subject:{subject_id}"
    if marker not in basis:
        basis.append(marker)


def _anchor_subject(
    envelope: str, template: dict, request: dict, token: dict
) -> list[str]:
    """COAZ §9 step 6: `subject.id` MUST equal the subject-identity claim."""
    expected = token.get("sub")
    if not isinstance(expected, str) or not expected:
        raise MappingError("the access token has no 'sub' claim; subject.id cannot be anchored")

    subject = request.get("subject")
    if not isinstance(subject, dict) or "id" not in subject:
        raise MappingError(
            "mapping produced no subject.id; every COAZ mapping must set it (COAZ §9 step 6)"
        )
    if subject["id"] != expected:
        raise MappingError(
            f"subject.id {subject['id']!r} does not match the token 'sub' ({expected!r}); "
            "refusing to call the PDP (COAZ §9 step 6)"
        )

    warnings: list[str] = []
    raw_subject = template.get("subject")
    raw_id = raw_subject.get("id") if isinstance(raw_subject, dict) else None
    if not (isinstance(raw_id, str) and raw_id.startswith("$token.")):
        warnings.append(
            "declared mapping sets subject.id from a non-subject-identity source; "
            "the PEP cannot verify it (COAZ §9 step 6)"
        )

    if envelope == "evaluations":
        entries = request.get("evaluations")
        if not isinstance(entries, list) or not entries:
            raise MappingError("the 'evaluations' envelope must contain a non-empty array")
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise MappingError(f"evaluations[{index}] must be a JSON object")
            if "subject" in entry:
                raise MappingError(
                    f"evaluations[{index}] carries a subject; a mapping MUST NOT override "
                    "the subject per evaluation (COAZ §9 step 6)"
                )

    if _records(request):
        _remember_subject(request, expected)
    return warnings


def build_request(
    message: dict,
    token: dict,
    tools: list[dict] | None = None,
    server_id: str | None = None,
) -> tuple[str, dict, list[str]]:
    """Return `(envelope, authzen_request, warnings)` or raise `MappingError`."""
    method = message.get("method")
    if not isinstance(method, str) or not method:
        raise MappingError("the JSON-RPC message has no method")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        raise MappingError("params must be a JSON object")

    mapping = mapping_for(message, tools)
    envelope, template = envelope_of(mapping)
    request = resolve_template(template, params, token)
    if not isinstance(request, dict):
        raise MappingError("the mapping envelope must resolve to a JSON object")

    _resolve_server_identity(request, server_id)
    warnings = _anchor_subject(envelope, template, request, token)
    return envelope, request, warnings


def _resolve_server_identity(request: dict, server_id: str | None) -> None:
    """COAZ §7.1: `resource.id` MUST name this MCP server as a single string.

    `$token.aud` resolves to whatever the issuer put in the token; RFC 7519 allows
    an array, and then only the deployment knows which member is this server.
    """
    nodes = [request, *(request.get("evaluations") or [])]
    for node in nodes:
        if not isinstance(node, dict):
            continue
        resource = node.get("resource")
        if not isinstance(resource, dict) or resource.get("type") != "mcp_server":
            continue
        aud = resource.get("id")
        if isinstance(aud, str) and aud:
            continue
        if isinstance(aud, list):
            if server_id:
                resource["id"] = server_id
                continue
            raise MappingError(
                "token 'aud' is an array and no server identifier is configured; pass "
                "--server-id so resource.id names this server (COAZ-MCP §7.1)"
            )
        raise MappingError("mcp_server resource.id must resolve to a non-empty string")


# ---------------------------------------------------------------------------
# The decision and the PEP
# ---------------------------------------------------------------------------


@dataclass
class Decision:
    allowed: bool
    code: int | None = None
    message: str = ""
    verdict: str | None = None
    rule: str | None = None
    action_id: str | None = None
    warnings: list[str] = field(default_factory=list)
    request: dict | None = None
    response: dict | None = None

    def to_json(self) -> dict:
        payload: dict[str, Any] = {"allowed": self.allowed}
        if not self.allowed:
            payload["error"] = {"code": self.code, "message": self.message}
        for key in ("verdict", "rule", "action_id", "warnings", "request"):
            value = getattr(self, key)
            if value not in (None, [], ""):
                payload[key] = value
        return payload

    def as_jsonrpc_error(self, request_id: Any) -> dict | None:
        """The response a gateway should return to the MCP client (COAZ §10)."""
        if self.allowed:
            return None
        return {
            "jsonrpc": JSONRPC,
            "id": request_id,
            "error": {"code": self.code, "message": self.message},
        }


Transport = Callable[[str, dict, dict], tuple[int, dict]]


class Guard:
    """One MCP message in, one decision out. Fails closed on every path."""

    def __init__(
        self,
        pdp_url: str,
        api_key: str | None = None,
        transport: Transport | None = None,
        timeout: float = 5.0,
        server_id: str | None = None,
    ) -> None:
        self.pdp_url = pdp_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.server_id = server_id
        self._transport = transport or self._http_post

    def _http_post(self, url: str, payload: dict, headers: dict) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read() or b"{}"
                return response.status, json.loads(raw)
        except urllib.error.HTTPError as error:
            body = error.read()[:200]
            raise PdpError(f"PDP returned HTTP {error.code}: {body!r}") from error
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise PdpError(f"cannot reach the PDP: {error}") from error

    @staticmethod
    def _is_pass_through(method: Any) -> bool:
        if not isinstance(method, str):
            return False
        return method in PASS_THROUGH_METHODS or method.startswith(PASS_THROUGH_PREFIXES)

    @staticmethod
    def _read_decision(envelope: str, body: dict) -> tuple[bool, dict]:
        if not isinstance(body, dict):
            raise PdpError("PDP response is not a JSON object")
        if envelope == "evaluation":
            decision = body.get("decision")
            if not isinstance(decision, bool):
                raise PdpError("PDP response has no boolean 'decision'")
            return decision, body.get("context") or {}

        entries = body.get("evaluations")
        if not isinstance(entries, list) or not entries:
            raise PdpError("PDP response has no 'evaluations' array")
        decisions = []
        for index, entry in enumerate(entries):
            decision = entry.get("decision") if isinstance(entry, dict) else None
            if not isinstance(decision, bool):
                raise PdpError(f"evaluations[{index}] has no boolean 'decision'")
            decisions.append(decision)
        # The first denial carries the reason.
        context = next(
            (
                (entry.get("context") or {})
                for entry in entries
                if isinstance(entry, dict) and not entry.get("decision")
            ),
            {},
        )
        return all(decisions), context

    @staticmethod
    def _denial_message(verdict: Any, rule: Any) -> str:
        if verdict == "escalate":
            return f"Access denied pending human approval: {rule or 'escalation required'}"
        return f"Access denied: {rule or 'policy denied the action'}"

    def check(
        self, message: dict, token: dict, tools: list[dict] | None = None
    ) -> Decision:
        method = message.get("method")
        if self._is_pass_through(method):
            return Decision(
                allowed=True,
                verdict="pass_through",
                message=f"{method} is pass-through (COAZ-MCP §7.7)",
            )

        try:
            envelope, request, warnings = build_request(
                message, token, tools, self.server_id
            )
        except MappingError as error:
            return Decision(allowed=False, code=CODE_INVALID_PARAMS, message=str(error))

        path = "/access/v1/evaluation" if envelope == "evaluation" else "/access/v1/evaluations"
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"

        try:
            status, body = self._transport(self.pdp_url + path, request, headers)
        except PdpError as error:
            return Decision(
                allowed=False,
                code=CODE_INTERNAL,
                message=str(error),
                request=request,
                warnings=warnings,
            )
        if status != 200:
            return Decision(
                allowed=False,
                code=CODE_INTERNAL,
                message=f"PDP returned HTTP {status}",
                request=request,
                warnings=warnings,
            )

        try:
            allowed, context = self._read_decision(envelope, body)
        except PdpError as error:
            return Decision(
                allowed=False,
                code=CODE_INTERNAL,
                message=str(error),
                request=request,
                warnings=warnings,
            )

        aether = context.get("aether") if isinstance(context, dict) else None
        verdict = aether.get("verdict") if isinstance(aether, dict) else None
        rule = aether.get("rule") if isinstance(aether, dict) else None
        action_id = aether.get("action_id") if isinstance(aether, dict) else None

        return Decision(
            allowed=allowed,
            code=None if allowed else CODE_DENIED,
            message="" if allowed else self._denial_message(verdict, rule),
            verdict=verdict,
            rule=rule,
            action_id=action_id,
            warnings=warnings,
            request=request,
            response=body,
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _tools_from(payload: Any) -> list[dict] | None:
    """Accept a tools/list result, its `tools` array, or a bare array."""
    if payload is None:
        return None
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        if isinstance(payload.get("tools"), list):
            return payload["tools"]
        result = payload.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return result["tools"]
    raise SystemExit("--tools must be a tools/list result, its `tools` array, or a tools array")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="COAZ-MCP enforcement point for an AuthZEN PDP (Aether adapter)."
    )
    parser.add_argument("--pdp", default="http://127.0.0.1:8081", help="PDP base URL")
    parser.add_argument(
        "--api-key", default=None, help="Bearer key for the PDP, if it requires one"
    )
    parser.add_argument("--token", required=True, help="decoded access-token claims (JSON)")
    parser.add_argument("--message", required=True, help="one MCP JSON-RPC message (JSON)")
    parser.add_argument("--tools", default=None, help="tools/list result, for declared mappings")
    parser.add_argument(
        "--server-id",
        default=None,
        help="this MCP server's resource identifier, used when the token's aud is an array",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="print the constructed AuthZEN request instead of calling the PDP",
    )
    args = parser.parse_args(argv)

    message = _load_json(args.message)
    token = _load_json(args.token)
    tools = _tools_from(_load_json(args.tools)) if args.tools else None

    if args.offline:
        try:
            envelope, request, warnings = build_request(
                message, token, tools, args.server_id
            )
        except MappingError as error:
            print(f"mapping error: {error}", file=sys.stderr)
            return 2
        print(
            json.dumps(
                {"envelope": envelope, "request": request, "warnings": warnings},
                indent=2,
            )
        )
        return 0

    decision = Guard(args.pdp, args.api_key, server_id=args.server_id).check(
        message, token, tools
    )
    print(json.dumps(decision.to_json(), indent=2))
    if decision.allowed:
        return 0
    return 1 if decision.code == CODE_DENIED else 2


if __name__ == "__main__":
    raise SystemExit(main())




