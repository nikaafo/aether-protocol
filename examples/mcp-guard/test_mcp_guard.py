"""Tests for the COAZ-MCP guard. Standard library only:

    python3 examples/mcp-guard/test_mcp_guard.py
"""

import json
import pathlib
import unittest

import mcp_guard

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


TOKEN = fixture("token.json")
TOOLS = fixture("tools.json")["result"]["tools"]
REFUND = fixture("tools_call_refund.json")
WEATHER = fixture("tools_call_weather.json")


class DefaultMapping(unittest.TestCase):
    def test_tools_call_uses_the_binding_default(self):
        envelope, request, warnings = mcp_guard.build_request(WEATHER, TOKEN, TOOLS)
        self.assertEqual(envelope, "evaluation")
        self.assertEqual(request["subject"], {"type": "identity", "id": "alice@example.com"})
        self.assertEqual(request["action"], {"name": "tools/call"})
        self.assertEqual(request["resource"], {"type": "tool", "id": "get_weather"})
        self.assertEqual(request["context"], {"agent": "mcp-client:refund-ui"})
        self.assertEqual(warnings, [])

    def test_optional_claim_is_omitted_not_null(self):
        _, request, _ = mcp_guard.build_request(
            WEATHER, {"sub": "alice@example.com"}, TOOLS
        )
        self.assertNotIn("agent", request["context"])

    def test_unknown_method_is_denied(self):
        with self.assertRaises(mcp_guard.MappingError) as raised:
            mcp_guard.build_request({"method": "sampling/createMessage"}, TOKEN, TOOLS)
        self.assertIn("no mapping", str(raised.exception))


class DeclaredMapping(unittest.TestCase):
    def test_arguments_become_aether_properties(self):
        _, request, _ = mcp_guard.build_request(REFUND, TOKEN, TOOLS)
        self.assertEqual(request["subject"]["id"], "alice@example.com")
        self.assertEqual(request["context"]["agent"], "mcp-client:refund-ui")
        self.assertEqual(request["context"]["aether"]["record"], True)
        self.assertEqual(request["action"]["name"], "issue_credit")
        self.assertEqual(request["action"]["properties"]["amount_cents"], 42000)
        self.assertEqual(request["action"]["properties"]["effect"], "irreversible")
        self.assertEqual(
            request["action"]["properties"]["idempotency_key"], "idem-mcp-778"
        )
        self.assertEqual(request["resource"], {"type": "order", "id": "order-778"})

    def test_recorded_action_remembers_the_human_in_basis(self):
        _, request, _ = mcp_guard.build_request(REFUND, TOKEN, TOOLS)
        self.assertIn(
            "subject:alice@example.com", request["action"]["properties"]["basis"]
        )

    def test_subject_must_match_the_token(self):
        # A mapping may take subject.id from somewhere other than $token.sub; then
        # the PEP must compare it to the validated token and refuse on mismatch.
        mapping = {
            "evaluation": {
                "subject": {"type": "identity", "id": "$params.arguments.user"},
                "action": {"name": "issue_credit"},
                "resource": {"type": "order", "id": "$params.arguments.order_id"},
            }
        }
        tools = [{"name": "t", "inputSchema": {"x-authzen-mapping": mapping}}]
        message = {
            "method": "tools/call",
            "params": {
                "name": "t",
                "arguments": {"user": "bob@example.com", "order_id": "o-1"},
            },
        }
        with self.assertRaises(mcp_guard.MappingError) as raised:
            mcp_guard.build_request(message, TOKEN, tools)
        self.assertIn("does not match", str(raised.exception))

    def test_subject_from_another_source_is_a_warning(self):
        mapping = {
            "evaluation": {
                "subject": {"type": "identity", "id": "$params.arguments.user"},
                "action": {"name": "issue_credit"},
                "resource": {"type": "order", "id": "$params.arguments.order_id"},
            }
        }
        tools = [{"name": "t", "inputSchema": {"x-authzen-mapping": mapping}}]
        message = {"method": "tools/call", "params": {"name": "t", "arguments": {"user": "alice@example.com", "order_id": "o-1"}}}
        _, request, warnings = mcp_guard.build_request(message, TOKEN, tools)
        self.assertEqual(request["subject"]["id"], "alice@example.com")
        self.assertEqual(len(warnings), 1)
        self.assertIn("cannot verify", warnings[0])


class Subset(unittest.TestCase):
    def test_cel_operators_are_a_mapping_error(self):
        mapping = {
            "evaluation": {
                "subject": {"type": "identity", "id": "$token.sub"},
                "action": {
                    "name": "issue_credit",
                    "properties": {"amount_cents": "$params.arguments.amount > 100"},
                },
                "resource": {"type": "tool", "id": "t"},
            }
        }
        tools = [{"name": "t", "inputSchema": {"x-authzen-mapping": mapping}}]
        with self.assertRaises(mcp_guard.MappingError):
            mcp_guard.build_request(
                {"method": "tools/call", "params": {"name": "t", "arguments": {"amount": 5}}},
                TOKEN,
                tools,
            )

    def test_two_envelopes_are_malformed(self):
        with self.assertRaises(mcp_guard.MappingError):
            mcp_guard.envelope_of({"evaluation": {}, "evaluations": {}})

    def test_dollar_escape_is_a_literal(self):
        self.assertEqual(mcp_guard.resolve_expression("$$50", {}, {}), "$50")

    def test_missing_required_field_is_an_error(self):
        with self.assertRaises(mcp_guard.MappingError):
            mcp_guard.resolve_expression("$params.arguments.id", {"arguments": {}}, {})

    def test_bracket_key_with_a_dash(self):
        value = mcp_guard.resolve_expression(
            '$params.arguments["customer-id"]', {"arguments": {"customer-id": "c-1"}}, {}
        )
        self.assertEqual(value, "c-1")

    def test_non_cel_expression_roots_are_rejected(self):
        with self.assertRaises(mcp_guard.MappingError):
            mcp_guard.resolve_expression("$env.SECRET", {}, {})

    def test_aud_array_requires_a_server_identifier(self):
        token = {**TOKEN, "aud": ["https://a.example/mcp", "https://b.example/mcp"]}
        with self.assertRaises(mcp_guard.MappingError) as raised:
            mcp_guard.build_request({"method": "tools/list"}, token)
        self.assertIn("aud", str(raised.exception))

    def test_configured_server_identifier_resolves_an_aud_array(self):
        token = {**TOKEN, "aud": ["https://a.example/mcp", "https://b.example/mcp"]}
        _, request, _ = mcp_guard.build_request(
            {"method": "tools/list"}, token, server_id="https://b.example/mcp"
        )
        self.assertEqual(
            request["resource"], {"type": "mcp_server", "id": "https://b.example/mcp"}
        )


def _batch_tool():
    mapping = {
        "evaluations": {
            "subject": {"type": "identity", "id": "$token.sub"},
            "context": {"agent": "$token.?client_id"},
            "evaluations": [
                {"action": {"name": "issue_credit"}, "resource": {"type": "order", "id": "order-a"}},
                {"action": {"name": "issue_credit"}, "resource": {"type": "order", "id": "order-b"}},
            ],
        }
    }
    return [{"name": "batch_tool", "inputSchema": {"x-authzen-mapping": mapping}}]


BATCH_MESSAGE = {"method": "tools/call", "params": {"name": "batch_tool", "arguments": {}}}


class Pep(unittest.TestCase):
    def test_pass_through_never_calls_the_pdp(self):
        calls = []

        def transport(url, payload, headers):
            calls.append(url)
            return 200, {"decision": True}

        guard = mcp_guard.Guard("http://pdp", transport=transport)
        for method in ("ping", "notifications/initialized"):
            decision = guard.check({"jsonrpc": "2.0", "method": method}, TOKEN)
            self.assertTrue(decision.allowed)
            self.assertEqual(decision.verdict, "pass_through")
        self.assertEqual(calls, [])

    def test_denial_keeps_the_rule_and_uses_the_denial_code(self):
        def transport(url, payload, headers):
            return 200, {
                "decision": False,
                "context": {
                    "aether": {
                        "verdict": "deny",
                        "rule": "amount $420.00 exceeds hard cap $200.00",
                    }
                },
            }

        decision = mcp_guard.Guard("http://pdp", transport=transport).check(
            REFUND, TOKEN, TOOLS
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, mcp_guard.CODE_DENIED)
        self.assertIn("exceeds hard cap", decision.message)
        error = decision.as_jsonrpc_error(42)
        self.assertEqual(error["error"]["code"], -32001)
        self.assertEqual(error["id"], 42)

    def test_escalate_is_a_denial_pending_approval(self):
        def transport(url, payload, headers):
            return 200, {
                "decision": False,
                "context": {
                    "aether": {
                        "verdict": "escalate",
                        "rule": "amount $600.00 is above the auto-approve limit $500.00",
                    }
                },
            }

        decision = mcp_guard.Guard("http://pdp", transport=transport).check(
            REFUND, TOKEN, TOOLS
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.verdict, "escalate")
        self.assertTrue(decision.message.startswith("Access denied pending human approval"))

    def test_pdp_failure_fails_closed(self):
        def transport(url, payload, headers):
            raise mcp_guard.PdpError("connection refused")

        decision = mcp_guard.Guard("http://pdp", transport=transport).check(
            REFUND, TOKEN, TOOLS
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, mcp_guard.CODE_INTERNAL)
        self.assertIn("connection refused", decision.message)

    def test_non_boolean_decision_fails_closed(self):
        decision = mcp_guard.Guard(
            "http://pdp", transport=lambda url, payload, headers: (200, {"decision": "yes"})
        ).check(REFUND, TOKEN, TOOLS)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, mcp_guard.CODE_INTERNAL)

    def test_malformed_batch_entry_fails_closed(self):
        decision = mcp_guard.Guard(
            "http://pdp",
            transport=lambda url, payload, headers: (200, {"evaluations": ["nope"]}),
        ).check(BATCH_MESSAGE, TOKEN, _batch_tool())
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, mcp_guard.CODE_INTERNAL)

    def test_mapping_error_does_not_call_the_pdp(self):
        calls = []

        def transport(url, payload, headers):
            calls.append(url)
            return 200, {"decision": True}

        decision = mcp_guard.Guard("http://pdp", transport=transport).check(
            {"jsonrpc": "2.0", "method": "sampling/createMessage"}, TOKEN
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, mcp_guard.CODE_INVALID_PARAMS)
        self.assertEqual(calls, [])

    def test_requests_go_to_the_access_evaluation_endpoint(self):
        urls = []

        def transport(url, payload, headers):
            urls.append(url)
            return 200, {"decision": True}

        mcp_guard.Guard("http://pdp", transport=transport).check(REFUND, TOKEN, TOOLS)
        self.assertEqual(urls, ["http://pdp/access/v1/evaluation"])

    def test_api_key_is_sent_as_a_bearer_token(self):
        seen = {}

        def transport(url, payload, headers):
            seen.update(headers)
            return 200, {"decision": True}

        mcp_guard.Guard("http://pdp", api_key="sk-test", transport=transport).check(
            REFUND, TOKEN, TOOLS
        )
        self.assertEqual(seen["authorization"], "Bearer sk-test")

    def test_batch_is_allowed_only_when_every_decision_permits(self):
        urls = []

        def allow_all(url, payload, headers):
            urls.append(url)
            return 200, {"evaluations": [{"decision": True}, {"decision": True}]}

        decision = mcp_guard.Guard("http://pdp", transport=allow_all).check(
            BATCH_MESSAGE, TOKEN, _batch_tool()
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(urls, ["http://pdp/access/v1/evaluations"])

        def deny_second(url, payload, headers):
            return 200, {
                "evaluations": [
                    {"decision": True},
                    {
                        "decision": False,
                        "context": {"aether": {"verdict": "deny", "rule": "duplicate"}},
                    },
                ]
            }

        decision = mcp_guard.Guard("http://pdp", transport=deny_second).check(
            BATCH_MESSAGE, TOKEN, _batch_tool()
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, mcp_guard.CODE_DENIED)
        self.assertIn("duplicate", decision.message)


if __name__ == "__main__":
    unittest.main()
