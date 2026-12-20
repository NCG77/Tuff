"""CLI to audit and synchronize Razorpay subscription plans safely.

Examples:
    python -m scripts.sync_razorpay_plans --dry-run
    python -m scripts.sync_razorpay_plans --apply --mode test
    python -m scripts.sync_razorpay_plans --apply --mode live --confirm-live
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
from typing import Any, Sequence

from dotenv import load_dotenv

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
_BACKEND_DIR = os.path.dirname(_SCRIPTS_DIR)
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

# Match backend/db.py env loading order (earlier files and process env win).
load_dotenv(os.path.join(_BACKEND_DIR, ".env.local"))
load_dotenv(os.path.join(_BACKEND_DIR, ".env"))
load_dotenv(os.path.join(_BACKEND_DIR, os.pardir, ".env"))

from db import SessionLocal, init_db  # noqa: E402
from razorpay_service import (  # noqa: E402
    RazorpayGateway,
    detect_razorpay_mode,
    redact_razorpay_text,
    sync_razorpay_plans,
)


def _load_catalog_constants() -> tuple[dict[str, Any], tuple[str, ...]]:
    """Read PLAN_CATALOG and PURCHASABLE_TIERS from backend/app.py without side effects."""
    app_path = os.path.join(_BACKEND_DIR, "app.py")
    with open(app_path, "r", encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=app_path)

    values: dict[str, Any] = {}
    targets = {"PLAN_CATALOG", "PURCHASABLE_TIERS"}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in targets:
                    values[target.id] = ast.literal_eval(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id in targets and node.value is not None:
                values[node.target.id] = ast.literal_eval(node.value)

    if "PLAN_CATALOG" not in values or "PURCHASABLE_TIERS" not in values:
        raise RuntimeError("Could not locate PLAN_CATALOG and PURCHASABLE_TIERS in backend/app.py")

    return values["PLAN_CATALOG"], tuple(values["PURCHASABLE_TIERS"])


def _parse_currencies(raw: str) -> tuple[str, ...]:
    items = [part.strip().upper() for part in (raw or "").split(",") if part.strip()]
    if not items:
        raise ValueError("At least one currency must be provided via --currencies.")
    for currency in items:
        if currency not in ("INR", "USD"):
            raise ValueError(f"Unsupported currency {currency!r}. Allowed: INR, USD.")
    # Preserve order while deduplicating.
    return tuple(dict.fromkeys(items))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit or synchronize Razorpay subscription plans with razorpay_plans table."
    )
    action_group = parser.add_mutually_exclusive_group()
    action_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect remote plans and DB mappings without creating or updating plans (default).",
    )
    action_group.add_argument(
        "--apply",
        action="store_true",
        help="Create missing plans on Razorpay and persist verified mappings in the database.",
    )
    parser.add_argument(
        "--mode",
        choices=("test", "live"),
        default=None,
        help="Expected Razorpay mode. Must match RAZORPAY_KEY_ID prefix.",
    )
    parser.add_argument(
        "--currencies",
        default="INR,USD",
        help="Comma-separated currencies to check/sync (default: INR,USD).",
    )
    parser.add_argument(
        "--pricing-version",
        default=os.getenv("RAZORPAY_PRICING_VERSION", "v1"),
        help="Pricing catalog version tag (default: v1 or $RAZORPAY_PRICING_VERSION).",
    )
    parser.add_argument(
        "--merchant-account",
        default=os.getenv("RAZORPAY_MERCHANT_ID", "").strip() or "default",
        help="Logical merchant account tag decoupled from key rotation (default: default or $RAZORPAY_MERCHANT_ID).",
    )
    parser.add_argument(
        "--confirm-live",
        action="store_true",
        help="Required confirmation flag when running --apply against --mode live.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print structured JSON report instead of human-readable summary.",
    )
    return parser


def _print_error(message: str, *, as_json: bool) -> None:
    safe = redact_razorpay_text(message)
    if as_json:
        print(json.dumps({"ok": False, "error": safe}, indent=2))
    else:
        print(f"ERROR: {safe}", file=sys.stderr)


def _format_human_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        (
            f"Razorpay plan sync ({'APPLY' if summary['apply'] else 'DRY-RUN'}) "
            f"mode={summary['mode']} merchant={summary['merchant_account']} "
            f"version={summary['pricing_version']} currencies={','.join(summary['currencies'])}"
        ),
        (
            f"Summary: expected={summary['expected']} valid={summary['valid']} "
            f"reused={summary['reused']} created={summary['created']} "
            f"missing={summary['missing']} mismatched={summary['mismatched']} "
            f"unsupported={summary['unsupported']} errors={summary['errors']}"
        ),
    ]
    for section in ("valid", "reused", "created", "missing", "mismatched", "unsupported", "errors"):
        items = report.get(section) or []
        if not items:
            continue
        lines.append(f"\n[{section.upper()}]")
        for item in items:
            label = f"{item.get('tier')}/{item.get('cycle')}/{item.get('currency')} amount={item.get('amount')}"
            extra_parts = []
            if item.get("plan_id"):
                extra_parts.append(f"plan_id={item['plan_id']}")
            if item.get("reason"):
                extra_parts.append(f"reason={item['reason']}")
            if item.get("category"):
                extra_parts.append(f"category={item['category']}")
            if item.get("safe_message"):
                extra_parts.append(f"message={item['safe_message']}")
            suffix = f" ({', '.join(extra_parts)})" if extra_parts else ""
            lines.append(f"  - {label}{suffix}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    apply_changes = bool(args.apply)

    try:
        currencies = _parse_currencies(args.currencies)
    except ValueError as exc:
        _print_error(str(exc), as_json=args.as_json)
        return 2

    key_id = os.getenv("RAZORPAY_KEY_ID", "").strip()
    key_secret = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
    detected_mode = detect_razorpay_mode(key_id)

    if detected_mode not in ("test", "live") or not key_secret:
        _print_error(
            "RAZORPAY_KEY_ID (rzp_test_* or rzp_live_*) and RAZORPAY_KEY_SECRET must be configured.",
            as_json=args.as_json,
        )
        return 2

    target_mode = args.mode or detected_mode
    if detected_mode != target_mode:
        _print_error(
            f"Mode mismatch: --mode {target_mode} does not match configured RAZORPAY_KEY_ID mode ({detected_mode}).",
            as_json=args.as_json,
        )
        return 2

    if apply_changes and target_mode == "live" and not args.confirm_live:
        _print_error(
            "Refusing to run --apply against live mode without --confirm-live.",
            as_json=args.as_json,
        )
        return 2

    try:
        plan_catalog, purchasable_tiers = _load_catalog_constants()
    except Exception as exc:
        _print_error(f"Failed to load plan catalog: {exc}", as_json=args.as_json)
        return 1

    init_db()
    db = SessionLocal()
    try:
        with RazorpayGateway(key_id, key_secret) as gateway:
            report = sync_razorpay_plans(
                db,
                gateway,
                plan_catalog,
                purchasable_tiers,
                mode=target_mode,
                merchant_account=args.merchant_account,
                pricing_version=args.pricing_version,
                currencies=currencies,
                apply=apply_changes,
            )
    except Exception as exc:
        _print_error(f"Plan sync failed: {exc}", as_json=args.as_json)
        return 1
    finally:
        db.close()

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(_format_human_report(report))

    return 0 if report.get("summary", {}).get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
