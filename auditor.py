import argparse
import json
import sys
from typing import Any, Dict, List

from redact import redact_obj


def _as_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if value is None:
        return []
    return [str(value)]


def audit_iam_data(data: Dict[str, Any], key_age_threshold: int = 90) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    if not data.get("root_mfa_enabled", True):
        findings.append({
            "severity": "HIGH",
            "check": "ROOT_MFA_MISSING",
            "resource": f"account:{data.get('account_id', 'unknown')}",
            "detail": "Root account does not have MFA enabled.",
        })

    for policy in data.get("policies", []):
        p_name = policy.get("name", "unknown")
        p_arn = policy.get("arn", p_name)
        for stmt in policy.get("statements", []):
            effect = str(stmt.get("effect", "")).lower()
            actions = _as_list(stmt.get("action") or stmt.get("Action"))
            resources = _as_list(stmt.get("resource") or stmt.get("Resource"))
            if effect == "allow" and "*" in actions and "*" in resources:
                findings.append({
                    "severity": "CRITICAL",
                    "check": "WILDCARD_ADMIN_POLICY",
                    "resource": p_arn,
                    "detail": f"Policy '{p_name}' allows Action '*' on Resource '*'.",
                })

    for user in data.get("users", []):
        u_name = user.get("username", "unknown")
        u_arn = user.get("arn", u_name)
        if user.get("console_login") and not user.get("mfa_enabled"):
            findings.append({
                "severity": "HIGH",
                "check": "CONSOLE_USER_WITHOUT_MFA",
                "resource": u_arn,
                "detail": f"User '{u_name}' has console access without MFA.",
            })

        for key in user.get("access_keys", []):
            age = int(key.get("age_days", 0))
            status = key.get("status", "Active")
            if status == "Active" and age > key_age_threshold:
                findings.append({
                    "severity": "MEDIUM",
                    "check": "STALE_ACCESS_KEY",
                    "resource": key.get("key_id", u_arn),
                    "detail": f"Active access key for '{u_name}' is {age} days old (> {key_age_threshold}d).",
                })

    return findings


def load_live_iam(region: str) -> Dict[str, Any]:
    try:
        import boto3  # type: ignore
    except ImportError as exc:
        raise RuntimeError("boto3 is not installed. Run: pip install -r requirements.txt") from exc

    iam = boto3.client("iam", region_name=region)
    summary = iam.get_account_summary().get("SummaryMap", {})
    root_mfa = bool(summary.get("AccountMFAEnabled", 0))

    users_out: List[Dict[str, Any]] = []
    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for u in page.get("Users", []):
            uname = u["UserName"]
            mfa_devices = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            has_login = True
            try:
                iam.get_login_profile(UserName=uname)
            except iam.exceptions.NoSuchEntityException:
                has_login = False

            key_records = []
            for k in keys:
                age_days = 0
                if k.get("CreateDate"):
                    from datetime import datetime, timezone
                    age_days = (datetime.now(timezone.utc) - k["CreateDate"]).days
                key_records.append({
                    "key_id": k.get("AccessKeyId", ""),
                    "status": k.get("Status", "Active"),
                    "age_days": age_days,
                })

            users_out.append({
                "username": uname,
                "arn": u.get("Arn", uname),
                "console_login": has_login,
                "mfa_enabled": len(mfa_devices) > 0,
                "access_keys": key_records,
            })

    return {
        "account_id": "live-account",
        "root_mfa_enabled": root_mfa,
        "policies": [],
        "users": users_out,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only AWS IAM least-privilege auditor.")
    parser.add_argument("--fixture", help="Path to local IAM JSON fixture for offline testing.")
    parser.add_argument("--live", action="store_true", help="Run read-only boto3 IAM scan.")
    parser.add_argument("--region", default="us-east-1", help="AWS region for boto3 client.")
    parser.add_argument("--max-key-age", type=int, default=90, help="Max allowed access key age in days.")
    args = parser.parse_args()

    if args.fixture:
        with open(args.fixture, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        mode = "fixture-read-only"
    elif args.live:
        data = load_live_iam(args.region)
        mode = "live-read-only"
    else:
        parser.error("Provide either --fixture <path> or --live")
        return 2

    findings = audit_iam_data(data, key_age_threshold=args.max_key_age)
    report = {
        "mode": mode,
        "finding_count": len(findings),
        "findings": findings,
    }
    print(json.dumps(redact_obj(report), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())