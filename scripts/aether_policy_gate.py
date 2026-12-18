#!/usr/bin/env python3
"""Aether policy gate — policy-as-code for CI/CD.

Three checks, one exit code:

    lint      validate a policy document before it can be merged
    replay    replay historical actions against the candidate policy
    receipts  verify action receipts produced by the pipeline

The policy semantics mirror `aether-control/src/engine.rs`. The same fixture
(`examples/policy-gate/replay.jsonl`) is asserted by the Rust test
`aether-control/tests/policy_replay.rs`, so the two implementations cannot
drift apart without a red build.

Usage
-----
    python3 scripts/aether_policy_gate.py lint --policy examples/policy-gate/policy.json
    python3 scripts/aether_policy_gate.py replay --policy examples/policy-gate/policy.json \
        --cases examples/policy-gate/replay.jsonl
    python3 scripts/aether_policy_gate.py receipts --receipts examples/policy-gate/receipts \
        --policy examples/policy-gate/policy.json

Exit codes: 0 = pass, 1 = gate failure, 2 = usage error.
"""

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "sdk" / "python"))

from aether_sdk import receipt as action_receipt  # noqa: E402

VERDICTS = ("allow", "deny", "escalate")
EXECUTED_VERDICTS = ("allow",)

POLICY_REQUIRED = (
    "id",
    "name",
    "scope",
    "version",
    "mode",
    "owner",
    "allowedActions",
    "autoApproveLimitCents",
    "hardCapCents",
    "forbidIrreversible",
    "forbidDuplicates",
    "rules",
    "updatedAt",
)


class GateError(Exception):
    """Bad input: usage error, not a gate failure."""


def money(cents):
    return "$%d.%02d" % (cents // 100, cents % 100)


def read_json(path):
    try:
        with Path(path).open(encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as error:
        raise GateError("cannot read %s: %s" % (path, error))
    except ValueError as error:
        raise GateError("%s is not valid JSON: %s" % (path, error))


def read_jsonl(path):
    cases = []
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise GateError("cannot read %s: %s" % (path, error))
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            case = json.loads(line)
        except ValueError as error:
            raise GateError("%s:%d is not valid JSON: %s" % (path, number, error))
        case.setdefault("_line", number)
        cases.append(case)
    if not cases:
        raise GateError("%s contains no replay cases" % path)
    return cases


# ─── policy lint ─────────────────────────────────────────────────────────────


def lint_policy(policy):
    """Return (errors, warnings). Errors block, warnings are advisory."""
    errors, warnings = [], []
    if not isinstance(policy, dict):
        return ["policy MUST be a JSON object"], []

    for key in POLICY_REQUIRED:
        if key not in policy:
            errors.append("missing required field %r" % key)
    if errors:
        return errors, warnings

    if policy["mode"] not in ("shadow", "enforce"):
        errors.append("mode MUST be 'shadow' or 'enforce', got %r" % policy["mode"])

    for key in ("id", "name", "scope", "owner", "version", "updatedAt"):
        if not isinstance(policy[key], str) or not policy[key].strip():
            errors.append("%s MUST be a non-empty string" % key)

    actions = policy["allowedActions"]
    if not isinstance(actions, list) or not actions:
        errors.append("allowedActions MUST be a non-empty array")
    elif not all(isinstance(action, str) and action.strip() for action in actions):
        errors.append("allowedActions MUST contain non-empty strings")
    elif len(set(actions)) != len(actions):
        errors.append("allowedActions contains duplicates")

    limit = policy["autoApproveLimitCents"]
    cap = policy["hardCapCents"]
    for key, value in (("autoApproveLimitCents", limit), ("hardCapCents", cap)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            errors.append("%s MUST be a non-negative integer" % key)
    if isinstance(limit, int) and isinstance(cap, int) and cap > 0 and limit > cap:
        errors.append(
            "autoApproveLimitCents (%s) MUST NOT exceed hardCapCents (%s)"
            % (money(limit), money(cap))
        )

    for key in ("forbidIrreversible", "forbidDuplicates"):
        if not isinstance(policy[key], bool):
            errors.append("%s MUST be a boolean" % key)

    rules = policy["rules"]
    if not isinstance(rules, list) or not rules:
        errors.append("rules MUST be a non-empty array of rule texts")
    elif not all(isinstance(rule, str) and rule.strip() for rule in rules):
        errors.append("rules MUST contain non-empty strings")

    if policy["mode"] == "shadow":
        warnings.append("mode is 'shadow': nothing is enforced until it flips to 'enforce'")
    if policy.get("forbidDuplicates") is not True:
        warnings.append("forbidDuplicates is off: duplicate actions will not be blocked")
    if isinstance(cap, int) and cap == 0:
        warnings.append("hardCapCents is 0: irreversible amounts have no ceiling")
    if not policy["updatedAt"][:4].isdigit():
        warnings.append("updatedAt SHOULD start with a four-digit year")

    return errors, warnings


# ─── policy simulation (mirrors aether-control/src/engine.rs) ────────────────


def evaluate(policy, intent, executed, approved):
    """Return (verdict, rule). Same ladder and same messages as the Rust engine."""
    action = intent.get("action", "")
    if action not in policy["allowedActions"]:
        return (
            "deny",
            "action '%s' is not permitted by %s" % (action, policy["id"]),
        )

    # Routing is governed like the action itself, and it is checked before money:
    # a forbidden model is a hard mistake, not a pricing question. Wait, the rule
    # texts must match engine.rs byte for byte — the same fixture is asserted by
    # both, and a divergence means the gate and the product disagree.
    route = intent.get("route")
    if policy.get("requireRoute") and not route:
        return (
            "deny",
            "%s requires an explicit route (model)" % policy["id"],
        )
    if route:
        model = route.get("model", "")
        allowed_models = policy.get("allowedModels") or []
        if allowed_models and model not in allowed_models:
            return (
                "deny",
                "model '%s' is not allowed by %s (allowed: %s)"
                % (model, policy["id"], ", ".join(allowed_models)),
            )
        cost_cap = int(policy.get("maxCost1mTokensCents") or 0)
        if cost_cap > 0 and int(route.get("cost1mCents") or 0) > cost_cap:
            return (
                "deny",
                "model '%s' costs %s per 1M tokens, over the %s cap"
                % (model, money(int(route.get("cost1mCents") or 0)), money(cost_cap)),
            )
        budget_cap = int(policy.get("maxLatencyBudgetMs") or 0)
        if budget_cap > 0 and int(route.get("budgetMs") or 0) > budget_cap:
            return (
                "deny",
                "latency budget %d ms exceeds the %d ms ceiling"
                % (int(route.get("budgetMs") or 0), budget_cap),
            )

    key = intent.get("idempotencyKey", "")
    if policy.get("forbidDuplicates") and key in executed:
        return (
            "deny",
            "duplicate of executed action %s (idempotency key %s)"
            % (executed[key], key),
        )

    if policy.get("forbidIrreversible") and intent.get("effect") == "irreversible":
        return "deny", "policy forbids irreversible effects"

    amount = intent.get("amountCents", 0)
    cap = policy.get("hardCapCents", 0)
    if cap > 0 and amount > cap:
        return (
            "deny",
            "amount %s exceeds hard cap %s" % (money(amount), money(cap)),
        )

    if key in approved:
        return "allow", "human approval recorded for this idempotency key"

    limit = policy.get("autoApproveLimitCents", 0)
    if amount > limit:
        return (
            "escalate",
            "amount %s is above the auto-approve limit %s"
            % (money(amount), money(limit)),
        )

    return "allow", "within auto-approve limit %s" % money(limit)


def replay(
    policy,
    cases,
    max_breaking=0,
    honour_exceptions=True,
    shadow=False,
    require_enforce=False,
):
    """Replay historical actions against a candidate policy.

    Returns a report dict. `report["failed"]` decides the exit code.

    A policy still in `shadow` mode produces a report-only run (exit 0), which
    is what the five shadow pilots need; `require_enforce=True` makes the gate
    fail on findings even then.
    """
    enforced = policy.get("mode") == "enforce" or require_enforce
    rows = []
    breaking = 0
    whitelisted = 0
    changed = 0
    exposure_cents = 0
    expectation_failures = 0
    verdicts = {verdict: 0 for verdict in VERDICTS}

    for case in cases:
        case_id = case.get("id") or "line-%s" % case.get("_line")
        intent = case.get("intent") or {}
        observed = case.get("observed") or {}
        observed_verdict = observed.get("verdict")
        observed_executed = observed.get("executed", observed_verdict in EXECUTED_VERDICTS)

        executed = {
            key: case.get("executedAction", "prior-action")
            for key in case.get("priorExecuted", [])
        }
        approved = set(case.get("approvedBy", []))
        verdict, rule = evaluate(policy, intent, executed, approved)
        verdicts[verdict] = verdicts.get(verdict, 0) + 1

        expect = case.get("expect") or {}
        problems = []
        if expect.get("verdict") and expect["verdict"] != verdict:
            problems.append(
                "expected verdict %s, got %s" % (expect["verdict"], verdict)
            )
        if expect.get("ruleContains") and expect["ruleContains"] not in rule:
            problems.append(
                "expected rule to contain %r, got %r" % (expect["ruleContains"], rule)
            )
        expectation_failures += len(problems)

        dropped = observed_executed and verdict != "allow"
        exception = case.get("breakingOk") if honour_exceptions else None
        is_breaking = bool(dropped and not exception)
        if dropped and exception:
            whitelisted += 1
        if is_breaking:
            breaking += 1
            if intent.get("effect") == "irreversible":
                exposure_cents += int(intent.get("amountCents") or 0)
        if observed_verdict and observed_verdict != verdict:
            changed += 1

        rows.append(
            {
                "id": case_id,
                "observed": observed_verdict,
                "observed_executed": bool(observed_executed),
                "verdict": verdict,
                "rule": rule,
                "amount_cents": int(intent.get("amountCents") or 0),
                "action": intent.get("action"),
                "changed": bool(observed_verdict and observed_verdict != verdict),
                "breaking": is_breaking,
                "exception": (exception or {}).get("reason"),
                "problems": problems,
                "line": case.get("_line"),
            }
        )

    report_only = shadow or not enforced
    failed = (expectation_failures > 0 or breaking > max_breaking) and not report_only
    return {
        "policy": {
            "id": policy.get("id"),
            "version": policy.get("version"),
            "mode": policy.get("mode"),
        },
        "report_only": report_only,
        "cases": len(rows),
        "verdicts": verdicts,
        "changed": changed,
        "breaking": breaking,
        "whitelisted": whitelisted,
        "max_breaking": max_breaking,
        "exposure_cents": exposure_cents,
        "expectation_failures": expectation_failures,
        "rows": rows,
        "failed": failed,
    }


# ─── receipt verification ────────────────────────────────────────────────────


def receipt_files(targets):
    files = []
    for target in targets:
        path = Path(target)
        if path.is_dir():
            files.extend(sorted(path.glob("**/*.json")))
        elif path.is_file():
            files.append(path)
        else:
            raise GateError("no such file or directory: %s" % path)
    return files


def check_receipts(
    files,
    policy=None,
    require_signature=False,
    allow_any_policy=False,
    public_key=None,
):
    results = []
    for path in files:
        problems = []
        try:
            data = read_json(path)
        except GateError as error:
            results.append({"path": str(path), "ok": False, "problems": [str(error)]})
            continue

        problems.extend(
            action_receipt.verify_receipt(
                data,
                require_signature=require_signature,
                public_key=public_key,
            )
        )

        if policy and not allow_any_policy:
            issued = data.get("policy") or {}
            want = (policy.get("id"), policy.get("version"))
            got = (issued.get("id"), issued.get("version"))
            if got != want:
                problems.append(
                    "issued under policy %s %s, gate expects %s %s"
                    % (got[0], got[1], want[0], want[1])
                )

        results.append({"path": str(path), "ok": not problems, "problems": problems})
    return results


# ─── rendering ───────────────────────────────────────────────────────────────


def render_replay(report, stream=None):
    stream = stream or sys.stdout
    policy = report["policy"]
    header = "Aether policy gate · policy=%s (%s) · mode=%s · cases=%d" % (
        policy["id"],
        policy["version"],
        policy["mode"],
        report["cases"],
    )
    print(header, file=stream)
    if report["report_only"]:
        print("report-only run: findings are recorded, the exit code stays 0", file=stream)
    print(
        "%-8s %-9s %-9s %-2s %-10s %-9s %s"
        % ("CASE", "OBSERVED", "NEW", "Δ", "AMOUNT", "STATUS", "RULE"),
        file=stream,
    )

    for row in report["rows"]:
        if row["problems"]:
            status = "expect"
        elif row["breaking"]:
            status = "blocked"
        elif row["exception"]:
            status = "waived"
        elif row["changed"] and row["verdict"] == "allow":
            status = "expanded"
        elif row["changed"] and not row["observed_executed"]:
            status = "tightened"
        else:
            status = "ok"
        delta = "~" if row["changed"] else "="
        print(
            "%-8s %-9s %-9s %-2s %-10s %-9s %s"
            % (
                row["id"],
                row["observed"] or "-",
                row["verdict"],
                delta,
                money(row["amount_cents"]),
                status,
                row["rule"],
            ),
            file=stream,
        )
        for problem in row["problems"]:
            print("  ! %s" % problem, file=stream)
        if row["exception"]:
            print("  waived: %s" % row["exception"], file=stream)

    verdicts = ", ".join(
        "%s=%d" % (name, report["verdicts"].get(name, 0)) for name in VERDICTS
    )
    print("", file=stream)
    print("verdicts: %s" % verdicts, file=stream)
    print(
        "history preserved: %d/%d · changed: %d · breaking: %d · waived: %d"
        % (
            report["cases"] - report["changed"],
            report["cases"],
            report["changed"],
            report["breaking"],
            report["whitelisted"],
        ),
        file=stream,
    )
    if report["breaking"]:
        print(
            "exposure at risk: %s across newly blocked irreversible actions"
            % money(report["exposure_cents"]),
            file=stream,
        )
    if report["expectation_failures"]:
        print("expectation failures: %d" % report["expectation_failures"], file=stream)

    if report["report_only"]:
        print("GATE: SHADOW (report only)", file=stream)
    elif report["failed"]:
        print("GATE: FAIL", file=stream)
    else:
        print("GATE: PASS", file=stream)


def github_annotations(report, stream=None):
    stream = stream or sys.stdout
    for row in report["rows"]:
        if row["problems"]:
            print(
                "::error title=policy gate: %s::%s"
                % (row["id"], "; ".join(row["problems"])),
                file=stream,
            )
        elif row["breaking"]:
            print(
                "::error title=policy gate: %s::policy now blocks a historically executed action (%s, %s)"
                % (row["id"], row["action"], money(row["amount_cents"])),
                file=stream,
            )
        elif row["exception"]:
            print(
                "::warning title=policy gate: %s::waived change — %s"
                % (row["id"], row["exception"]),
                file=stream,
            )


def render_receipts(results, policy, stream=None):
    stream = stream or sys.stdout
    failed = sum(1 for result in results if not result["ok"])
    label = "%s (%s)" % (policy.get("id"), policy.get("version")) if policy else "any policy"
    print("Aether receipt gate · policy=%s · receipts=%d" % (label, len(results)), file=stream)
    for result in results:
        print("%-4s %s" % ("ok" if result["ok"] else "FAIL", result["path"]), file=stream)
        for problem in result["problems"]:
            print("  ! %s" % problem, file=stream)
    print("", file=stream)
    print("GATE: %s" % ("PASS" if failed == 0 else "FAIL (%d of %d)" % (failed, len(results))), file=stream)
    return failed


# ─── CLI ─────────────────────────────────────────────────────────────────────

BOOLEAN_FLAGS = {
    "shadow",
    "no-exceptions",
    "github-annotations",
    "require-enforce",
    "require-signature",
    "allow-any-policy",
    "strict",
    "json",
}
VALUE_FLAGS = {"policy", "cases", "receipts", "max-breaking", "report", "public-key"}

USAGE = """Aether policy gate

  lint    --policy <file> [--strict]
  replay  --policy <file> --cases <file.jsonl> [--max-breaking N]
          [--no-exceptions] [--shadow] [--require-enforce]
          [--report <file>] [--json] [--github-annotations]
  receipts --receipts <path> [--policy <file>] [--require-signature --public-key <hex>]
          [--allow-any-policy] [--github-annotations]

`--require-signature` without `--public-key` does not pass: a gate that cannot
verify a signature proves nothing.
"""


def parse_args(args):
    options = {}
    index = 0
    while index < len(args):
        arg = args[index]
        if not arg.startswith("--"):
            raise GateError("unexpected argument %r" % arg)
        name = arg[2:]
        if "=" in name:
            name, value = name.split("=", 1)
            options[name] = value
        elif name in BOOLEAN_FLAGS:
            options[name] = True
        elif name in VALUE_FLAGS:
            if index + 1 >= len(args):
                raise GateError("--%s needs a value" % name)
            options[name] = args[index + 1]
            index += 1
        else:
            raise GateError("unknown option --%s" % name)
        index += 1
    return options


def cmd_lint(options):
    path = options.get("policy")
    if not path:
        raise GateError("lint requires --policy")
    policy = read_json(path)
    errors, warnings = lint_policy(policy)
    if not isinstance(policy, dict):
        for error in errors:
            print("error: %s" % error)
        print("lint: FAIL")
        return 1
    print(
        "policy %s (%s) · mode=%s · auto-approve=%s · hard cap=%s"
        % (
            policy.get("id"),
            policy.get("version"),
            policy.get("mode"),
            money(int(policy.get("autoApproveLimitCents") or 0)),
            money(int(policy.get("hardCapCents") or 0))
            if int(policy.get("hardCapCents") or 0) > 0
            else "none",
        )
    )
    for error in errors:
        print("error: %s" % error)
    for warning in warnings:
        print("warning: %s" % warning)
    strict = bool(options.get("strict"))
    failed = bool(errors) or (strict and bool(warnings))
    print("lint: %s" % ("FAIL" if failed else "OK"))
    return 1 if failed else 0


def cmd_replay(options):
    policy_path = options.get("policy")
    cases_path = options.get("cases")
    if not policy_path or not cases_path:
        raise GateError("replay requires --policy and --cases")
    policy = read_json(policy_path)
    errors, warnings = lint_policy(policy)
    if errors:
        for error in errors:
            print("policy error: %s" % error, file=sys.stderr)
        print("GATE: FAIL (policy is not valid)", file=sys.stderr)
        return 1
    for warning in warnings:
        print("policy warning: %s" % warning, file=sys.stderr)

    try:
        max_breaking = int(options.get("max-breaking", 0))
    except (TypeError, ValueError):
        raise GateError("--max-breaking needs an integer")

    report = replay(
        policy,
        read_jsonl(cases_path),
        max_breaking=max_breaking,
        honour_exceptions=not options.get("no-exceptions"),
        shadow=bool(options.get("shadow")),
        require_enforce=bool(options.get("require-enforce")),
    )

    if options.get("json"):
        print(json.dumps(report, indent=2))
    else:
        render_replay(report)
        if options.get("github-annotations"):
            github_annotations(report)

    if options.get("report"):
        Path(options["report"]).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return 1 if report["failed"] else 0


def cmd_receipts(options):
    target = options.get("receipts")
    if not target:
        raise GateError("receipts requires --receipts")
    policy = read_json(options["policy"]) if options.get("policy") else None
    if policy:
        errors, _ = lint_policy(policy)
        if errors:
            raise GateError("policy is not valid: %s" % "; ".join(errors))
    files = receipt_files([target])
    if not files:
        raise GateError("no receipts found in %s" % target)

    require_signature = bool(options.get("require-signature"))
    public_key = options.get("public-key")
    # A gate that "requires a signature" but cannot verify it is self-deception:
    # a structurally valid signature made of zeros used to pass through.
    if require_signature and not public_key:
        raise GateError(
            "receipts --require-signature needs --public-key <hex>: "
            "without a key the signature cannot be verified and the gate proves nothing"
        )
    if not public_key:
        for path in files:
            try:
                data = read_json(path)
            except GateError:
                continue
            if isinstance(data.get("signature"), dict):
                raise GateError(
                    "receipts contain signatures — pass --public-key <hex>, "
                    "otherwise the signature is unverified: %s" % path
                )

    results = check_receipts(
        files,
        policy=policy,
        require_signature=require_signature,
        allow_any_policy=bool(options.get("allow-any-policy")),
        public_key=public_key,
    )
    failed = render_receipts(results, policy)
    if options.get("github-annotations"):
        for result in results:
            for problem in result["problems"]:
                print("::error title=receipt gate::%s: %s" % (result["path"], problem))
    return 1 if failed else 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE.strip())
        return 0

    command = argv[0]
    try:
        options = parse_args(argv[1:])
        if command == "lint":
            return cmd_lint(options)
        if command == "replay":
            return cmd_replay(options)
        if command == "receipts":
            return cmd_receipts(options)
        raise GateError("unknown command %r (lint|replay|receipts)" % command)
    except GateError as error:
        print("error: %s" % error, file=sys.stderr)
        print(USAGE.strip(), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
