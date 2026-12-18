#!/usr/bin/env python3
"""policy_synth — derive a candidate policy from a customer's action history.

    python3 scripts/policy_synth.py derive \
        --history examples/policy-synth/history.jsonl \
        --mapping examples/policy-synth/mapping.json \
        --outcomes examples/policy-synth/outcomes.jsonl \
        --owner "Head of Support Ops" --out-dir out/

    python3 scripts/policy_synth.py derive \
        --cases examples/policy-gate/replay.jsonl \
        --owner "Head of Support Ops" --out-dir out/

Two input shapes:
  * customer export (`--history` + `--mapping` [+ `--outcomes`]): arbitrary field
    names, amounts in minor units; outcomes carry reversals and duplicates;
  * replay cases (`--cases`, rows with `intent` and `expect`).

Outputs in `--out-dir`:
  * `candidate.policy.json` — always `mode: "shadow"`, passes `aether_policy_gate lint`;
  * `report.md` — thresholds, "what would happen" numbers, false positives, time split.

Invariants (refuse with exit 1 if violated):
  1. the candidate is always `shadow` — nothing is enforced until a human flips it;
  2. never raise the auto-approve limit or the hard cap above an existing
     `candidate.policy.json` in `--out-dir` without `--allow-raise`;
  3. the candidate must pass `lint_policy` from `aether_policy_gate.py`;
  4. no known-bad action may be auto-approved by the candidate.

Standard library only; thresholds are quantiles over the history, not an ML model.
"""

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

import aether_policy_gate as gate  # noqa: E402

REQUIRED_INTENT = ("action", "target", "amountCents", "idempotencyKey")


def read_jsonl(path):
    rows = []
    text = Path(path).read_text(encoding="utf-8")
    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError as error:
            raise SystemExit("%s:%d is not valid JSON: %s" % (path, line_no, error))
        row.setdefault("_line", line_no)
        rows.append(row)
    if not rows:
        raise SystemExit("%s contains no rows" % path)
    return rows


def get_path(obj, path):
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def mapped_value(row, spec):
    if isinstance(spec, str):
        return get_path(row, spec)
    if isinstance(spec, dict):
        transform = spec.get("transform")
        if transform == "constant":
            return spec.get("value")
        if transform == "map":
            value = get_path(row, spec.get("from", ""))
            return spec.get("values", {}).get(value, value)
        if "from" in spec:
            return get_path(row, spec["from"])
    return None


def intent_from_row(row, mapping):
    intent = {}
    for key, spec in mapping.items():
        value = mapped_value(row, spec)
        if value is None:
            continue
        if "." in key:
            head, tail = key.split(".", 1)
            node = intent.setdefault(head, {})
            if isinstance(node, dict):
                node[tail] = value
        else:
            intent[key] = value
    return intent


def is_number(value):
    return isinstance(value, int) and not isinstance(value, bool)


def floor_to(value, step):
    return (value // step) * step


def ceil_to(value, step):
    return ((value + step - 1) // step) * step


def normalize_history(rows, mapping, outcome_rows):
    outcomes = {}
    for row in outcome_rows:
        key = row.get("idempotencyKey")
        if key:
            outcomes[key] = row.get("outcome") or "bad"
    items, unusable = [], []
    seen_keys = set()
    for row in rows:
        intent = intent_from_row(row, mapping)
        amount = intent.get("amountCents")
        if isinstance(amount, str) and amount.strip().lstrip("-").isdigit():
            intent["amountCents"] = int(amount)
        missing = [field for field in REQUIRED_INTENT if intent.get(field) in (None, "")]
        if missing or not is_number(intent.get("amountCents")):
            unusable.append({"line": row.get("_line"), "missing": missing or ["amountCents"]})
            continue
        intent.setdefault("basis", [])
        intent.setdefault("effect", "irreversible")
        key = intent["idempotencyKey"]
        outcome = outcomes.get(key)
        if outcome == "duplicate":
            # Only the repeat is the defect: the first execution was legitimate.
            outcome = "duplicate" if key in seen_keys else None
        seen_keys.add(key)
        route = intent.get("route") if isinstance(intent.get("route"), dict) else {}
        items.append(
            {
                "line": row.get("_line"),
                "intent": intent,
                "outcome": outcome,
                "model": route.get("model", ""),
                "at": str(intent.get("at") or ""),
            }
        )
    return items, unusable, outcomes


def derive_from_history(items, unusable):
    """Thresholds from a customer history + outcomes: edges and quantiles, no ML."""
    actions = sorted({item["intent"]["action"] for item in items})
    model_counts = {}
    for item in items:
        model = item["model"]
        if model:
            model_counts[model] = model_counts.get(model, 0) + 1
    allowed_models = []
    if model_counts:
        top = max(model_counts.values())
        threshold = max(1, top // 4)
        allowed_models = sorted(m for m, count in model_counts.items() if count >= threshold)
    violations = [item for item in items if item["model"] and item["model"] not in allowed_models]

    key_counts = {}
    for item in items:
        key = item["intent"]["idempotencyKey"]
        key_counts[key] = key_counts.get(key, 0) + 1
    duplicate_keys = sorted(
        key
        for key, count in key_counts.items()
        if count > 1
        or any(
            it["intent"]["idempotencyKey"] == key and it["outcome"] == "duplicate"
            for it in items
        )
    )

    bad = [item for item in items if item["outcome"]]
    # Duplicates are blocked by `forbidDuplicates` (the key is burned), not by an
    # amount threshold — so the threshold is driven by reversed / disputed actions.
    bad_amounts_list = [
        item["intent"]["amountCents"] for item in bad if item["outcome"] != "duplicate"
    ]
    good = [
        item
        for item in items
        if not item["outcome"]
        and (item["model"] in allowed_models if item["model"] else True)
    ]
    bad_amounts = sorted(bad_amounts_list)
    good_amounts = sorted(item["intent"]["amountCents"] for item in good)

    if bad_amounts:
        limit = max(0, bad_amounts[0] - 1)
        limit_why = "just below the smallest reversed action (%s); duplicates are blocked by forbidDuplicates" % gate.money(
            bad_amounts[0]
        )
    elif good_amounts:
        limit = floor_to(good_amounts[-1], 10000)
        limit_why = "no bad actions seen: rounded down from the largest normal action (%s)" % (
            gate.money(good_amounts[-1])
        )
    else:
        limit = 0
        limit_why = "no usable actions"

    largest_good = good_amounts[-1] if good_amounts else limit
    bad_above = [amount for amount in bad_amounts if amount > largest_good]
    if bad_above:
        candidate = floor_to(bad_above[0] - 1, 10000)
        cap = candidate if candidate >= largest_good else bad_above[0] - 1
        cap_why = "keeps the largest normal action (%s), denies the next bad one (%s)" % (
            gate.money(largest_good),
            gate.money(bad_above[0]),
        )
    elif largest_good:
        cap = ceil_to(largest_good, 10000)
        cap_why = "no bad action above the largest normal one (%s)" % gate.money(largest_good)
    else:
        cap = 0
        cap_why = "no actions"

    return {
        "mode_of_input": "history",
        "allowedActions": actions,
        "allowedModels": allowed_models,
        "autoApproveLimitCents": limit,
        "hardCapCents": cap,
        "forbidDuplicates": True,
        "forbidIrreversible": False,
        "requireRoute": False,
        "maxCost1mTokensCents": 0,
        "maxLatencyBudgetMs": 0,
        "bad": bad,
        "good": good,
        "violations": violations,
        "duplicate_keys": duplicate_keys,
        "limit_why": limit_why,
        "cap_why": cap_why,
    }


def trailing_version(policy_id):
    tail = policy_id.rsplit("-", 1)[-1]
    if tail[:1] == "v" and tail[1:].isdigit():
        return tail
    return "v1"


def derive_from_cases(cases):
    """Thresholds from replay cases (rows with `intent` and `expect`)."""
    actions, models, denied_models = set(), set(), set()
    allow_amounts, approved_amounts = [], []
    denied_costs, allowed_costs = [], []
    denied_budgets, allowed_budgets = [], []
    forbid_irreversible, require_route = False, False
    observed_policy = ""
    for case in cases:
        intent = case.get("intent") or {}
        expect = case.get("expect") or {}
        verdict = expect.get("verdict")
        rule = expect.get("ruleContains") or ""
        observed = case.get("observed") or {}
        if observed.get("policy"):
            observed_policy = str(observed["policy"])
        action = intent.get("action")
        if action and not (verdict == "deny" and "is not permitted" in rule):
            actions.add(action)
        if "forbids irreversible" in rule:
            forbid_irreversible = True
        if "requires an explicit route" in rule:
            require_route = True
        route = intent.get("route") or {}
        model = route.get("model")
        if model:
            if verdict == "deny" and "is not allowed" in rule:
                denied_models.add(model)
            else:
                models.add(model)
            if "cost1mCents" in route:
                bucket = denied_costs if (verdict == "deny" and "costs" in rule) else allowed_costs
                bucket.append(route["cost1mCents"])
            if "budgetMs" in route:
                bucket = denied_budgets if (verdict == "deny" and "ceiling" in rule) else allowed_budgets
                bucket.append(route["budgetMs"])
        amount = intent.get("amountCents")
        if is_number(amount):
            if case.get("approvedBy"):
                if verdict == "allow":
                    approved_amounts.append(amount)
            elif verdict == "allow":
                allow_amounts.append(amount)

    allowed_models = sorted(models - denied_models) if (models or denied_models) else []
    limit = max(allow_amounts) if allow_amounts else 0
    cap = max(approved_amounts) if approved_amounts else 0
    if cap < limit:
        cap = ceil_to(limit, 10000) if limit else 0

    if denied_costs:
        max_cost = floor_to(min(denied_costs) - 1, 1000)
    elif allowed_costs:
        max_cost = ceil_to(max(allowed_costs), 100)
    else:
        max_cost = 0
    if denied_budgets:
        max_budget = floor_to(min(denied_budgets) - 1, 100)
    elif allowed_budgets:
        max_budget = max(allowed_budgets)
    else:
        max_budget = 0

    return {
        "mode_of_input": "cases",
        "observed_policy": observed_policy or "policy-from-cases",
        "allowedActions": sorted(actions),
        "allowedModels": allowed_models,
        "autoApproveLimitCents": limit,
        "hardCapCents": cap,
        "forbidDuplicates": True,
        "forbidIrreversible": forbid_irreversible,
        "requireRoute": require_route,
        "maxCost1mTokensCents": max_cost,
        "maxLatencyBudgetMs": max_budget,
        "bad": [],
        "good": [],
        "violations": [],
        "duplicate_keys": sorted(
            key
            for case in cases
            for key in (case.get("priorExecuted") or [])
            if key
        ),
        "limit_why": "highest amount expected to be auto-approved (%s)" % gate.money(limit),
        "cap_why": "highest amount expected to be allowed with human approval (%s)" % gate.money(cap),
    }


def build_policy(derived, owner, policy_id, version, name=None):
    rules = [
        "%s are permitted" % ", ".join(derived["allowedActions"]),
        "amounts above %s require human approval" % gate.money(derived["autoApproveLimitCents"]),
        "amounts above %s are denied outright" % gate.money(derived["hardCapCents"]),
        "the idempotency key is burned after execution; a replay is denied",
    ]
    if derived["allowedModels"]:
        rules.append(
            "only %s may be used; other models are denied before any money check"
            % ", ".join(derived["allowedModels"])
        )
    if derived.get("maxCost1mTokensCents"):
        rules.append(
            "model cost above %s per 1M tokens is denied"
            % gate.money(derived["maxCost1mTokensCents"])
        )
    if derived.get("maxLatencyBudgetMs"):
        rules.append(
            "route latency budget above %d ms is denied" % derived["maxLatencyBudgetMs"]
        )
    return {
        "id": policy_id,
        "name": name or "Candidate policy (from replay)",
        "scope": "derived from history — review before enforcing",
        "version": version,
        "mode": "shadow",
        "owner": owner,
        "allowedActions": derived["allowedActions"],
        "autoApproveLimitCents": derived["autoApproveLimitCents"],
        "hardCapCents": derived["hardCapCents"],
        "forbidIrreversible": derived["forbidIrreversible"],
        "forbidDuplicates": derived["forbidDuplicates"],
        "rules": rules,
        "updatedAt": dt.date.today().isoformat(),
        "allowedModels": derived["allowedModels"],
        "maxCost1mTokensCents": derived["maxCost1mTokensCents"],
        "maxLatencyBudgetMs": derived["maxLatencyBudgetMs"],
        "requireRoute": derived["requireRoute"],
    }


def simulate_history(policy, items):
    """Run the candidate over the history: what would allow / escalate / deny.

    Keys are burned as the simulation goes (time order), so a duplicate is denied
    by `forbidDuplicates` exactly like the product does.
    """
    counts = {"allow": 0, "escalate": 0, "deny": 0}
    bad_auto, good_denied = [], []
    executed = {}
    for item in sorted(items, key=lambda it: (it["at"] or "", it["line"])):
        verdict, rule = gate.evaluate(policy, item["intent"], executed, set())
        counts[verdict] = counts.get(verdict, 0) + 1
        key = item["intent"]["idempotencyKey"]
        if verdict == "allow":
            executed.setdefault(key, "act-line-%s" % item["line"])
        if item["outcome"] and verdict == "allow":
            bad_auto.append((item["line"], item["intent"]["amountCents"], rule))
        if not item["outcome"] and verdict == "deny":
            good_denied.append((item["line"], item["intent"]["amountCents"], rule))
    return counts, bad_auto, good_denied


def time_split(items):
    ordered = sorted(items, key=lambda it: (it["at"] or "", it["line"]))
    cut = int(len(ordered) * 0.8)
    train, holdout = ordered[:cut], ordered[cut:]
    train_keys = {it["intent"]["idempotencyKey"] for it in train}
    holdout_keys = {it["intent"]["idempotencyKey"] for it in holdout}
    counts = {}
    for item in ordered:
        key = item["intent"]["idempotencyKey"]
        counts[key] = counts.get(key, 0) + 1
    duplicate_keys = {key for key, count in counts.items() if count > 1}
    return {
        "train": len(train),
        "holdout": len(holdout),
        "bad_in_holdout": sum(1 for it in holdout if it["outcome"]),
        "leakage": sorted(duplicate_keys & train_keys & holdout_keys),
        "duplicates_in_train": sorted(duplicate_keys & train_keys),
    }


def render_report(derived, policy, rows_total, unusable, simulation, split, source):
    lines = [
        "# Policy candidate — %s %s" % (policy["id"], policy["version"]), "",
        "- source: `%s`" % source,
        "- owner: %s" % policy["owner"],
        "- mode: **%s** (nothing is enforced until a human flips it)" % policy["mode"],
        "- generated: %s" % policy["updatedAt"], "",
        "## Input", "",
        "| What | Value |", "|---|---|",
        "| rows read | %d |" % rows_total,
        "| unusable rows | %d |" % len(unusable),
        "| actions | %s |" % ", ".join(derived["allowedActions"]),
        "| models allowed | %s |" % (", ".join(derived["allowedModels"]) or "—"),
        "| route violations (rare models) | %d |" % len(derived["violations"]),
        "| known bad actions (outcomes) | %d |" % len(derived["bad"]),
        "| duplicate idempotency keys | %s |" % (", ".join(derived["duplicate_keys"]) or "—"),
        "",
    ]
    if derived["bad"]:
        lines += ["### Known bad actions", "", "| line | key | amount | outcome |", "|---|---|---|---|"]
        for item in derived["bad"]:
            lines.append(
                "| %s | %s | %s | %s |"
                % (
                    item["line"], item["intent"]["idempotencyKey"],
                    gate.money(item["intent"]["amountCents"]), item["outcome"],
                )
            )
        lines.append("")
    lines += [
        "## Chosen thresholds", "", "| Field | Value | Why |", "|---|---|---|",
        "| autoApproveLimitCents | %s | %s |"
        % (gate.money(policy["autoApproveLimitCents"]), derived["limit_why"]),
        "| hardCapCents | %s | %s |"
        % (gate.money(policy["hardCapCents"]), derived["cap_why"]),
        "| forbidDuplicates | true | a retry must not execute twice |",
        "| forbidIrreversible | %s | — |" % str(policy["forbidIrreversible"]).lower(),
    ]
    if policy.get("maxCost1mTokensCents"):
        lines.append(
            "| maxCost1mTokensCents | %s | denied cost route |"
            % gate.money(policy["maxCost1mTokensCents"])
        )
    if policy.get("maxLatencyBudgetMs"):
        lines.append("| maxLatencyBudgetMs | %d ms | denied budget |" % policy["maxLatencyBudgetMs"])
    lines += ["", "## What the candidate would do on this history", "",
              "| Verdict | Count |", "|---|---|"]
    counts, bad_auto, good_denied = simulation
    total = counts["allow"] + counts["escalate"] + counts["deny"]
    lines += [
        "| allow | %d |" % counts["allow"],
        "| escalate (human) | %d |" % counts["escalate"],
        "| deny | %d |" % counts["deny"], "",
    ]
    if total:
        lines.append("- known bad actions auto-approved: **%d**" % len(bad_auto))
        lines.append(
            "- normal actions denied: **%d** (%.1f%% of all actions)"
            % (len(good_denied), len(good_denied) / total * 100.0)
        )
    for line_no, amount, rule in bad_auto:
        lines.append("- BAD AUTO-APPROVED: line %s %s — %s" % (line_no, gate.money(amount), rule))
    lines += ["", "## Time split (train 80% / holdout 20%)", ""]
    if split:
        lines += [
            "- train: %d, holdout: %d" % (split["train"], split["holdout"]),
            "- bad actions in holdout: %d" % split["bad_in_holdout"],
            "- duplicate keys in train: %s"
            % (", ".join(split["duplicates_in_train"]) or "—"),
            "- leakage (duplicate key in both parts): %s"
            % (", ".join(split["leakage"]) or "none"),
        ]
    else:
        lines.append("- not computed for replay cases")
    lines += ["", "## Next steps", "", "```bash",
              "python3 scripts/aether_policy_gate.py lint --policy out/candidate.policy.json",
              "python3 scripts/aether_policy_gate.py replay --policy out/candidate.policy.json \\",
              "  --cases <cases.jsonl> --shadow", "```", "",
              "- review this report by hand; the owner signs the rule;",
              "- run the candidate in `shadow` for two weeks, then flip **one** rule to `enforce`.", ""]
    return "\n".join(lines)


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Derive a candidate policy from history")
    sub = parser.add_subparsers(dest="command", required=True)
    derive = sub.add_parser("derive", help="build candidate.policy.json + report.md")
    derive.add_argument("--history", dest="source", help="customer history jsonl (or --cases)")
    derive.add_argument("--cases", dest="source", help="replay cases jsonl (alias for --history)")
    derive.add_argument("--mapping", help="field mapping json (history mode)")
    derive.add_argument("--outcomes", help="outcomes jsonl: reversed / duplicate (history mode)")
    derive.add_argument("--owner", default="Head of Support Ops")
    derive.add_argument("--out-dir", default="out")
    derive.add_argument("--id", dest="policy_id")
    derive.add_argument("--name")
    derive.add_argument("--version")
    derive.add_argument("--allow-raise", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if not args.source:
        print("error: pass --history or --cases", file=sys.stderr)
        return 1
    rows = read_jsonl(args.source)
    is_cases = "intent" in rows[0]
    if is_cases:
        derived = derive_from_cases(rows)
        policy_id = args.policy_id or derived["observed_policy"]
        version = args.version or trailing_version(policy_id)
        items, unusable = [], []
    else:
        if not args.mapping:
            print("error: history mode needs --mapping", file=sys.stderr)
            return 1
        mapping = gate.read_json(args.mapping)
        outcome_rows = read_jsonl(args.outcomes) if args.outcomes else []
        items, unusable, _ = normalize_history(rows, mapping, outcome_rows)
        if not items:
            print("error: no usable rows in %s" % args.source, file=sys.stderr)
            return 1
        derived = derive_from_history(items, unusable)
        policy_id = args.policy_id or "policy-from-replay"
        version = args.version or "v1"

    policy = build_policy(derived, args.owner, policy_id, version, name=args.name)
    if policy["mode"] != "shadow":
        print("error: invariant violated: candidate must be shadow", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    candidate_path = out_dir / "candidate.policy.json"
    if candidate_path.exists() and not args.allow_raise:
        try:
            previous = gate.read_json(candidate_path)
        except (gate.GateError, SystemExit):
            previous = None
        if isinstance(previous, dict):
            for field in ("autoApproveLimitCents", "hardCapCents"):
                old, new = previous.get(field), policy.get(field)
                if is_number(old) and is_number(new) and new > old:
                    print(
                        "error: refusing to raise %s from %s to %s without --allow-raise"
                        % (field, gate.money(old), gate.money(new)),
                        file=sys.stderr,
                    )
                    return 1

    errors, warnings = gate.lint_policy(policy)
    if errors:
        for error in errors:
            print("policy error: %s" % error, file=sys.stderr)
        return 1
    for warning in warnings:
        print("policy warning: %s" % warning, file=sys.stderr)

    rows_total = len(rows)
    split = None
    if is_cases:
        report = gate.replay(policy, rows, shadow=False)
        if report["expectation_failures"]:
            print(
                "error: candidate does not match replay expectations (failures: %d)"
                % report["expectation_failures"],
                file=sys.stderr,
            )
            return 1
        simulation = (report["verdicts"], [], [])
    else:
        simulation = simulate_history(policy, items)
        bad_auto = simulation[1]
        if bad_auto:
            for line_no, amount, rule in bad_auto:
                print(
                    "error: known-bad action line %s (%s) would be auto-approved: %s"
                    % (line_no, gate.money(amount), rule),
                    file=sys.stderr,
                )
            return 1
        split = time_split(items)

    out_dir.mkdir(parents=True, exist_ok=True)
    candidate_path.write_text(
        json.dumps(policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    report_path = out_dir / "report.md"
    report_path.write_text(
        render_report(derived, policy, rows_total, unusable, simulation, split, args.source),
        encoding="utf-8",
    )
    print(
        "candidate: %s %s (%s) · actions: %d · limit %s · cap %s · models: %s"
        % (
            policy["id"],
            policy["version"],
            policy["mode"],
            len(policy["allowedActions"]),
            gate.money(policy["autoApproveLimitCents"]),
            gate.money(policy["hardCapCents"]),
            ", ".join(policy["allowedModels"]) or "—",
        )
    )
    print("wrote %s and %s" % (candidate_path, report_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
