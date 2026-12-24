#!/usr/bin/env python3
"""Read-only evidence collector for the ai-breach-readiness skill.

Runs a closed list of AWS CLI calls (see CHECKS), saves selected fields of their answers to a new local
folder and writes counted facts to facts.json. It changes no resource in the account.

What to know before running it:
- Some AWS APIs return more than this script keeps. `lambda list-functions` answers include environment
  variables, `sns list-subscriptions` includes endpoints, `account get-alternate-contact` includes a name and
  e-mail. The script asks the AWS CLI for named fields only (--query), so those values stay inside the local
  CLI process: they are not printed, not saved and never reach the agent. Use --skip-lambda to avoid the
  Lambda calls altogether.
- The folder it writes holds account settings: role and user names, ARNs, trust policies, and for recent
  management events the caller, source address and user agent. Keep it private.
- If no IAM credential report exists yet, the script asks IAM to generate one (a stored report inside IAM,
  no resource changes). facts.json says when it did.
- A check that failed or was refused is listed under "not_checked". It is never reported as "nothing there".

Usage:
  python collect_aws.py --profile NAME [--expect-account 123456789012] [--regions all | eu-central-1,us-east-1]
                        [--days 90] [--out NEW_DIR] [--skip-events] [--skip-lambda]

Needs Python 3.9+ and AWS CLI v2. The AWS managed policy SecurityAudit is enough for everything except budgets.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# The closed list: service, operation -> must the caller pass --query (True) or is the answer safe as is (False)
CHECKS = {
    ("sts", "get-caller-identity"): False, ("iam", "get-account-summary"): True,
    ("iam", "get-credential-report"): False, ("iam", "generate-credential-report"): False,
    ("iam", "list-roles"): True, ("iam", "list-users"): True, ("iam", "list-open-id-connect-providers"): False,
    ("organizations", "describe-organization"): True, ("organizations", "list-policies"): True,
    ("organizations", "describe-policy"): True, ("s3control", "get-public-access-block"): True,
    ("s3api", "list-buckets"): True, ("budgets", "describe-budgets"): True,
    ("account", "get-alternate-contact"): True, ("cloudtrail", "describe-trails"): True,
    ("cloudtrail", "get-trail-status"): True, ("cloudtrail", "get-event-selectors"): True,
    ("cloudtrail", "lookup-events"): True, ("ec2", "describe-regions"): True, ("ec2", "describe-instances"): True,
    ("ec2", "get-instance-metadata-defaults"): True, ("ec2", "describe-security-group-rules"): True,
    ("guardduty", "list-detectors"): False, ("guardduty", "get-detector"): True,
    ("lambda", "list-functions"): True, ("lambda", "list-function-url-configs"): True,
    ("backup", "list-backup-vaults"): True, ("backup", "list-backup-plans"): True,
    ("cloudwatch", "describe-alarms"): True, ("logs", "describe-metric-filters"): True,
    ("events", "list-rules"): True, ("sns", "list-subscriptions"): True, ("securityhub", "describe-hub"): True,
    ("accessanalyzer", "list-analyzers"): True, ("bedrock", "get-model-invocation-logging-configuration"): True,
    ("iam", "list-account-aliases"): False, ("iam", "list-attached-user-policies"): True, ("iam", "list-user-policies"): False,
    ("iam", "list-groups-for-user"): True, ("iam", "list-attached-group-policies"): True, ("iam", "get-instance-profile"): True,
    ("iam", "list-attached-role-policies"): True, ("iam", "list-role-policies"): False,
    ("ec2", "describe-snapshots"): True, ("rds", "describe-db-instances"): True,
}
# Error codes that mean "this is not set up" for one specific operation. Anything else is a failed check.
ABSENT_CODES = {
    ("s3control", "get-public-access-block"): {"NoSuchPublicAccessBlockConfiguration"},
    ("account", "get-alternate-contact"): {"ResourceNotFoundException"},
    ("securityhub", "describe-hub"): {"InvalidAccessException", "ResourceNotFoundException"},
    ("organizations", "describe-organization"): {"AWSOrganizationsNotInUseException"},
    ("iam", "get-credential-report"): {"ReportNotPresent", "ReportExpired", "NoSuchEntity"},
}
FAILED, ABSENT = object(), object()
MARKER = re.compile(r"(?i)(^|[-_/.])i\d{4,}($|[-_/.@])|artex|artx|(^|[-_])arx[-_]?\d|pentest|probe[-_]?\d{4,5}|[-_]recon|csai-")
UA_MARKER = re.compile(r"(?i)artex|artx|pentest|security-scan|recon\)")
WIDE = re.compile(r"(?i)^(AdministratorAccess|PowerUserAccess|IAMFullAccess)$|FullAccess$")
READ_ONLY_POLICIES = {"SecurityAudit", "ViewOnlyAccess", "ReadOnlyAccess", "AWSBudgetsReadOnlyAccess"}
OLD_KEY_DAYS = 90
MAX_FUNCTIONS, MAX_SCPS, MAX_EVENTS, MAX_KEY_USERS = 300, 40, 100, 50
# Management events worth a look. In the commercial partition IAM events are recorded in us-east-1.
IAM_EVENTS = ["CreateUser", "DeleteUser", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "CreateLoginProfile",
              "UpdateLoginProfile", "AttachUserPolicy", "PutUserPolicy", "AddUserToGroup", "AttachGroupPolicy",
              "AttachRolePolicy", "PutRolePolicy", "CreatePolicyVersion", "UpdateAssumeRolePolicy", "CreateRole",
              "DeleteRole", "DeactivateMFADevice"]
REGIONAL_EVENTS = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteDetector",
                   "UpdateDetector", "CreateFunctionUrlConfig", "DeleteFunctionUrlConfig", "AuthorizeSecurityGroupIngress",
                   "ModifySecurityGroupRules", "RevokeSecurityGroupIngress",
                   "DeleteRecoveryPoint", "ScheduleKeyDeletion", "DeleteModelInvocationLoggingConfiguration"]
KEEP_PARAMS = ("userName", "roleName", "groupName", "policyArn", "policyName", "status", "trailName", "functionName",
               "authType", "groupId", "detectorId", "assumeRolePolicyDocument")
SCP_ACTIONS = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "iam:CreateAccessKey", "iam:CreateUser",
               "guardduty:DeleteDetector", "backup:Delete", "bedrock:", "organizations:LeaveOrganization"]


def good(value):
    return value is not FAILED and value is not ABSENT


class Aws:
    def __init__(self, profile, out):
        self.exe = shutil.which("aws")
        if not self.exe:
            sys.exit("The AWS CLI was not found. Install AWS CLI v2, or follow 'Without Python' in references/aws-checks.md.")
        self.profile, self.out = profile, out
        self.env = dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true", AWS_PAGER="")
        self.errors, self.calls, self.lock, self.trails = [], 0, threading.Lock(), {}

    def call(self, service, operation, *args, region=None, query=None, label=None):
        """Run one listed read-only call. Returns the parsed answer, ABSENT (not set up) or FAILED."""
        if (service, operation) not in CHECKS:
            raise RuntimeError(f"refused: {service} {operation} is not in the list of checks")
        if CHECKS[(service, operation)] and not query:
            raise RuntimeError(f"refused: {service} {operation} must name the fields it keeps")
        cmd = [self.exe, service, operation, *args, "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"]
        if self.profile:
            cmd += ["--profile", self.profile]
        if region:
            cmd += ["--region", region]
        if query:
            cmd += ["--query", query]
        try:
            run = subprocess.run(cmd, capture_output=True, timeout=180, check=False, env=self.env)
        except subprocess.TimeoutExpired:
            run = None
        with self.lock:
            self.calls += 1
        if run is not None and run.returncode == 0:
            body = run.stdout.decode("utf-8", "replace").strip()
            try:
                return json.loads(body) if body else None
            except ValueError:
                code = "UnreadableAnswer"
        else:
            text = "" if run is None else run.stderr.decode("utf-8", "replace")
            found = re.search(r"\((\w+)\)", text)
            code = "Timeout" if run is None else found.group(1) if found else (
                "EndpointUnreachable" if "Could not connect" in text else "CliError")
        if code in ABSENT_CODES.get((service, operation), ()):
            return ABSENT
        with self.lock:  # only the error code is kept: raw messages can carry names and ARNs
            self.errors.append({"check": label or f"{service} {operation}", "region": region or "global", "code": code})
        return FAILED

    def save(self, name, data, region="global"):
        folder = self.out / region
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{name}.json").write_text(json.dumps(data, indent=1, default=str, ensure_ascii=False), encoding="utf-8")


def days_since(value, now):
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    try:
        when = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))  # noqa: FURB162
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.timezone.utc)  # noqa: UP017
    return (now - when).days


def flag(value):
    return {"true": True, "false": False}.get(str(value or "").strip().lower())


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def account_of(principal):
    text = str(principal)
    if re.fullmatch(r"\d{12}", text):
        return text
    parts = text.split(":")
    return parts[4] if text.startswith("arn:") and len(parts) > 5 and re.fullmatch(r"\d{12}", parts[4]) else None


def read_trust(role, account):
    """One record per Allow statement and kind of principal in a role trust policy."""
    out = {"external": [], "oidc": [], "wildcard": [], "other_federated": 0}
    doc = role.get("trust") if isinstance(role.get("trust"), dict) else {}
    rank = ["missing", "exact", "review", "wildcard"]
    for index, st in enumerate(as_list(doc.get("Statement"))):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        cond = st.get("Condition") if isinstance(st.get("Condition"), dict) else {}
        base = {"role": role["name"], "statement": index, "has_condition": bool(cond)}
        aws = ["*"] if principal == "*" else as_list(principal.get("AWS")) if isinstance(principal, dict) else []
        if "*" in aws:
            out["wildcard"].append(base)
        accounts = sorted({a for a in map(account_of, aws) if a and a != account})
        if accounts:
            positive = {k.lower() for op, kv in cond.items() if op in ("StringEquals", "StringLike") and isinstance(kv, dict) for k in kv}
            out["external"].append({**base, "accounts": accounts, "external_id_required": "sts:externalid" in positive})
        for provider in as_list(principal.get("Federated")) if isinstance(principal, dict) else []:
            if "oidc-provider/" not in str(provider):
                out["other_federated"] += 1
                continue
            sub, values, aud = "missing", [], False
            for op, kv in cond.items():
                for key, val in (kv.items() if isinstance(kv, dict) else []):
                    if key.lower().endswith(":aud") and op == "StringEquals":
                        aud = True
                    if not key.lower().endswith(":sub"):
                        continue
                    vals = [str(v) for v in as_list(val)]
                    values += vals
                    if op == "StringEquals":
                        kind = "exact"
                    elif op == "StringLike":
                        kind = "wildcard" if any("*" in v or "?" in v for v in vals) else "exact"
                    else:
                        kind = "review"  # negated, IfExists and set operators: a person has to read these
                    sub = max(sub, kind, key=rank.index)
            out["oidc"].append({**base, "provider": str(provider).split("oidc-provider/", 1)[1], "sub": sub,
                                "sub_values": values[:5], "aud_checked": aud})
    return out


def user_policies(aws, user):
    """Names of the policies that give a user its rights (attached, inline, through groups). None if not readable."""
    names = []
    attached = aws.call("iam", "list-attached-user-policies", "--user-name", user, query="AttachedPolicies[].PolicyName", label="policies of users with keys")
    inline = aws.call("iam", "list-user-policies", "--user-name", user, label="policies of users with keys")
    groups = aws.call("iam", "list-groups-for-user", "--user-name", user, query="Groups[].GroupName", label="policies of users with keys")
    if not (good(attached) and good(inline) and good(groups)):
        return None
    names += attached or []
    names += [f"inline:{n}" for n in (inline or {}).get("PolicyNames") or []]
    for group in groups or []:
        got = aws.call("iam", "list-attached-group-policies", "--group-name", group, query="AttachedPolicies[].PolicyName", label="policies of users with keys")
        if not good(got):
            return None
        names += got or []
    return sorted(set(names))


def role_policies(aws, role):
    attached = aws.call("iam", "list-attached-role-policies", "--role-name", role, query="AttachedPolicies[].PolicyName", label="policies of roles")
    inline = aws.call("iam", "list-role-policies", "--role-name", role, label="policies of roles")
    if not (good(attached) and good(inline)):
        return None
    return sorted(set((attached or []) + [f"inline:{n}" for n in (inline or {}).get("PolicyNames") or []]))


def wide(names):
    return None if names is None else any(WIDE.search(n) for n in names)


def collect_global(aws, home, now, facts, expect):
    missing = facts["not_checked"]
    ident = aws.call("sts", "get-caller-identity")
    if not good(ident):
        sys.exit("Could not call sts get-caller-identity. Check the credentials and the profile name, then run again.")
    account = ident["Account"]
    if expect and expect != account:
        sys.exit(f"Stopped: these credentials belong to an account ending in {account[-4:]}, not the one given in --expect-account.")
    if ident["Arn"].endswith(":root"):
        sys.exit("Stopped: these are root user credentials. Use a role with the SecurityAudit policy.")
    aws.save("identity", ident)
    alias = aws.call("iam", "list-account-aliases", label="account alias")
    caller = re.search(r":assumed-role/([^/]+)/", ident["Arn"])
    mine = role_policies(aws, caller.group(1)) if caller else None
    facts["identity"] = {
        "arn": ident["Arn"], "account": account, "account_alias": ((alias or {}).get("AccountAliases") or [None])[0] if good(alias) else None,
        "role_policies": mine,
        "role_is_read_only_by_policy_names": None if mine is None else all(n in READ_ONLY_POLICIES for n in mine),
    }

    summary = aws.call("iam", "get-account-summary", query="SummaryMap")
    aws.save("iam-account-summary", summary if good(summary) else None)
    report = aws.call("iam", "get-credential-report", label="credential report")
    generated = False
    if report is ABSENT:
        generated = True
        for _ in range(10):
            state = aws.call("iam", "generate-credential-report", label="credential report")
            if not good(state) or state.get("State") == "COMPLETE":
                break
            time.sleep(2)
        report = aws.call("iam", "get-credential-report", label="credential report")
    rows = []
    if good(report) and report.get("Content"):
        rows = list(csv.DictReader(io.StringIO(base64.b64decode(report["Content"]).decode("utf-8"))))
        aws.save("iam-credential-report", rows)
        facts["credential_report_time"] = report.get("GeneratedTime")
    else:
        missing.append("credential report (users, keys, MFA)")
    keys, no_mfa, rights = [], [], {}
    root_row = next((r for r in rows if r.get("user") == "<root_account>"), {})
    for row in rows:
        user = row.get("user", "")
        if user == "<root_account>":
            continue
        if flag(row.get("password_enabled")) and flag(row.get("mfa_active")) is not True:
            no_mfa.append(user)
        for n in "12":
            if not flag(row.get(f"access_key_{n}_active")):
                continue
            age = days_since(row.get(f"access_key_{n}_last_rotated"), now)
            last = row.get(f"access_key_{n}_last_used_date")
            used = days_since(last, now)
            if user not in rights:
                rights[user] = user_policies(aws, user) if len(rights) < MAX_KEY_USERS else None
            keys.append({"user": user, "key": n, "age_days": age, "last_used_days": used, "never_used": last == "N/A",
                         "older_than_90_days": age is not None and age > OLD_KEY_DAYS,
                         "unused_90_days_or_never": last == "N/A" or (used is not None and used > OLD_KEY_DAYS),
                         "policies": rights[user], "wide_rights_by_policy_name": wide(rights[user])})
    smap = summary if good(summary) and isinstance(summary, dict) else {}

    def yes(key):
        return bool(smap[key]) if key in smap else None

    facts["iam"] = {
        "credential_report": bool(rows), "credential_report_generated_by_this_run": generated,
        "users": max(len(rows) - 1, 0) if rows else None,
        "active_keys": keys if rows else None, "console_users_without_mfa": no_mfa,
        "users_with_active_keys_and_wide_rights": sorted(u for u, names in rights.items() if wide(names)),
        "root": {"access_keys_present": yes("AccountAccessKeysPresent"), "mfa_enabled": yes("AccountMFAEnabled"),
                 "password_present": yes("AccountPasswordPresent") if "AccountPasswordPresent" in smap
                 else flag(root_row.get("password_enabled")),
                 "password_last_used_days": days_since(root_row.get("password_last_used"), now)},
    }

    roles = aws.call("iam", "list-roles", query="Roles[].{name:RoleName,path:Path,created:CreateDate,trust:AssumeRolePolicyDocument}")
    users = aws.call("iam", "list-users", query="Users[].{name:UserName,created:CreateDate}")
    providers = aws.call("iam", "list-open-id-connect-providers")
    aws.save("iam-oidc-providers", providers if good(providers) else None)
    if good(roles):
        roles = roles or []
        aws.save("iam-roles-trust", roles)
        trust = {"external": [], "oidc": [], "wildcard": [], "other_federated": 0}
        checked = [r for r in roles if not str(r.get("path", "")).startswith("/aws-service-role/")]
        for role in checked:
            got = read_trust(role, account)
            for key in ("external", "oidc", "wildcard"):
                trust[key] += got[key]
            trust["other_federated"] += got["other_federated"]
        facts["trust"] = {"roles_checked": len(checked), "statements_trusting_other_accounts": trust["external"],
                          "statements_trusting_oidc": trust["oidc"], "statements_with_wildcard_principal": trust["wildcard"],
                          "statements_trusting_saml_or_other_federation": trust["other_federated"]}
    else:
        roles = []
        missing.append("role trust policies")
        facts["trust"] = None
    if good(users):
        aws.save("iam-users", users or [])
    else:
        missing.append("user list")
    items = [(r["name"], r.get("created")) for r in roles] + [(u["name"], u.get("created")) for u in (users if good(users) else []) or []]
    fresh = []
    for name, made in items:
        age = days_since(made, now)
        if age is not None and 0 <= age <= facts["lookback_days"]:
            fresh.append(name)
    facts["names"] = {"marker_matches": sorted({n for n, _ in items if MARKER.search(n)}),
                      "created_within_lookback_and_still_present": sorted(fresh)}

    org = aws.call("organizations", "describe-organization", query="Organization.{id:Id,management:MasterAccountId,features:FeatureSet}")
    facts["organization"] = {"in_organization": None, "management_account": None, "this_is_management_account": None,
                             "custom_scps_listed": None, "scp_list_truncated": False, "scp_text_mentions": None}
    if org is ABSENT:
        facts["organization"]["in_organization"] = False
    elif good(org) and org:
        aws.save("organization", org)
        facts["organization"].update(in_organization=True, management_account=org.get("management"),
                                     this_is_management_account=org.get("management") == account)
        scps = aws.call("organizations", "list-policies", "--filter", "SERVICE_CONTROL_POLICY",
                        query="Policies[?AwsManaged==`false`].{id:Id,name:Name}", label="SCP list")
        if good(scps):
            scps = scps or []
            contents = []
            for pol in scps[:MAX_SCPS]:
                got = aws.call("organizations", "describe-policy", "--policy-id", pol["id"], query="Policy.Content", label="SCP content")
                if good(got):
                    contents.append({"name": pol["name"], "content": got})
            aws.save("organization-scps", contents)
            text = json.dumps(contents)
            facts["organization"].update(custom_scps_listed=len(scps), scp_list_truncated=len(scps) > MAX_SCPS,
                                         scp_text_mentions={a: a in text for a in SCP_ACTIONS} if contents else None)
        else:
            missing.append("SCP list (visible only from the management or a delegated administrator account)")
    else:
        missing.append("organization")

    pab = aws.call("s3control", "get-public-access-block", "--account-id", account, region=home, query="PublicAccessBlockConfiguration")
    budgets = aws.call("budgets", "describe-budgets", "--account-id", account, query="Budgets[].{name:BudgetName,type:BudgetType}", label="budgets")
    contact = aws.call("account", "get-alternate-contact", "--alternate-contact-type", "SECURITY", query="AlternateContact.AlternateContactType")
    names4 = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    facts["account"] = {
        "s3_block_public_access": "not configured" if pab is ABSENT else
        ("all four on" if all(pab.get(k) is True for k in names4) else "some off") if good(pab) and isinstance(pab, dict) else None,
        "budgets": len(budgets or []) if good(budgets) else None,
        "security_contact_set": False if contact is ABSENT else bool(contact) if good(contact) else None,
    }
    for name, value in (("account-level S3 public access block", pab), ("budgets", budgets), ("security contact", contact)):
        if value is FAILED:
            missing.append(name)
    buckets = aws.call("s3api", "list-buckets", query="Buckets[].Name", label="bucket names")
    return account, (set(buckets or []) if good(buckets) else None)


def lookups(aws, region, names, since, until):
    out, cut, failed = [], [], []
    for name in names:
        got = aws.call("cloudtrail", "lookup-events", "--lookup-attributes", f"AttributeKey=EventName,AttributeValue={name}",
                       "--start-time", since, "--end-time", until, "--page-size", "50", "--max-items", str(MAX_EVENTS),
                       region=region, query="Events[].CloudTrailEvent", label=f"event history: {name}")
        time.sleep(0.6)  # the lookup API allows two requests a second in one Region
        if not good(got):
            failed.append(name)
            continue
        if len(got or []) >= MAX_EVENTS:
            cut.append(name)
        for raw in got or []:
            try:
                ev = json.loads(raw)
            except (TypeError, ValueError):
                continue
            who = ev.get("userIdentity") if isinstance(ev.get("userIdentity"), dict) else {}
            params = ev.get("requestParameters") if isinstance(ev.get("requestParameters"), dict) else {}
            out.append({"id": ev.get("eventID"), "time": ev.get("eventTime"), "event": ev.get("eventName"), "region": ev.get("awsRegion"),
                        "who": who.get("arn") or who.get("principalId") or who.get("type"), "who_type": who.get("type"),
                        "ip": ev.get("sourceIPAddress"), "user_agent": str(ev.get("userAgent") or "")[:160],
                        "outcome": ev.get("errorCode") or "success",
                        "params": {k: params[k][:400 if k == "assumeRolePolicyDocument" else 120]
                                   for k in KEEP_PARAMS if isinstance(params.get(k), str)}})
    out.sort(key=lambda e: str(e["time"]))
    return out, cut, failed


def collect_region(aws, region, now, since, until, opts, buckets, events_only=False):
    f, missing = {"events_only": events_only}, []
    if events_only:
        events_part(aws, region, since, until, f, missing)
        f["not_checked"] = sorted(set(missing))
        print(f"  {region}: event history read", file=sys.stderr, flush=True)
        return f

    def ask(label, *args, **kw):
        got = aws.call(*args, region=region, label=label, **kw)
        if got is FAILED:
            missing.append(label)
        return got

    # The answer includes trails homed in other Regions that also log here, so every Region read adds to the list.
    trails = ask("trails", "cloudtrail", "describe-trails", query=(
        "trailList[].{name:Name,arn:TrailARN,home:HomeRegion,multiRegion:IsMultiRegionTrail,org:IsOrganizationTrail,"
        "bucket:S3BucketName,validation:LogFileValidationEnabled,logGroup:CloudWatchLogsLogGroupArn}"))
    for trail in (trails or []) if good(trails) else []:
        with aws.lock:
            known = aws.trails.get(trail["arn"])
        if known is None:
            status = aws.call("cloudtrail", "get-trail-status", "--name", trail["arn"], region=trail["home"], label="trail status",
                              query="{logging:IsLogging,lastDelivery:LatestDeliveryTime,lastError:LatestDeliveryError}")
            sel = aws.call("cloudtrail", "get-event-selectors", "--trail-name", trail["arn"], region=trail["home"], label="trail event selectors",
                           query="{advanced:AdvancedEventSelectors,basic:EventSelectors}")
            if status is FAILED or sel is FAILED:
                missing.append("trail status or event selectors")
            known = dict(trail)
            known.update(status if good(status) and status else {"logging": None})
            if known.get("lastDelivery"):
                try:
                    known["lastDelivery"] = dt.datetime.fromisoformat(known["lastDelivery"]).astimezone(dt.timezone.utc).isoformat(timespec="seconds")  # noqa: UP017
                except ValueError:
                    pass
            known["bucket_in_this_account"] = None if buckets is None else trail.get("bucket") in buckets
            known["s3_data_event_selector_present"] = "AWS::S3::Object" in json.dumps(sel) if good(sel) else None
            with aws.lock:
                aws.trails[trail["arn"]] = known
            aws.save("cloudtrail-trail-" + re.sub(r"[^A-Za-z0-9_-]", "_", trail["name"])[:60],
                     {**known, "selectors": sel if good(sel) else None}, trail["home"])

    ids = ask("GuardDuty", "guardduty", "list-detectors")
    f["guardduty_enabled"], f["guardduty_features_on"] = None, []
    if good(ids):
        details = [ask("GuardDuty", "guardduty", "get-detector", "--detector-id", d,
                       query="{status:Status,features:Features[].{name:Name,status:Status}}") for d in (ids or {}).get("DetectorIds") or []]
        on = [d for d in details if good(d) and d and d.get("status") == "ENABLED"]
        if all(good(d) for d in details):
            f["guardduty_enabled"] = bool(on)
        f["guardduty_features_on"] = sorted({x["name"] for d in on for x in (d.get("features") or []) if x.get("status") == "ENABLED"})

    inst = ask("instances", "ec2", "describe-instances", query=(
        "Reservations[].Instances[].{id:InstanceId,state:State.Name,tokens:MetadataOptions.HttpTokens,"
        "endpoint:MetadataOptions.HttpEndpoint,metadataState:MetadataOptions.State,hop:MetadataOptions.HttpPutResponseHopLimit,"
        "profile:IamInstanceProfile.Arn,public:PublicIpAddress,groups:SecurityGroups[].GroupId,name:Tags[?Key==`Name`]|[0].Value}"))
    f["instances"], f["instances_allowing_imdsv1"], f["instance_name_markers"], in_use = None, [], [], None
    if good(inst):
        alive = [i for i in inst or [] if i.get("state") not in ("terminated", "shutting-down")]
        aws.save("ec2-instances", alive, region)
        f["instances"] = len(alive)
        in_use = {}
        for i in alive:
            for g in i.get("groups") or []:
                in_use[g] = in_use.get(g, 0) + 1
        f["instances_allowing_imdsv1"] = [i["id"] for i in alive if i.get("endpoint") != "disabled" and i.get("tokens") != "required"]
        f["instances_with_pending_metadata_change"] = [i["id"] for i in alive if i.get("metadataState") == "pending"]
        f["instance_name_markers"] = sorted({i["name"] for i in alive if i.get("name") and MARKER.search(i["name"])})
        f["_profiles"] = [{"id": i["id"], "state": i.get("state"), "has_public_ipv4": bool(i.get("public")), "profile": i["profile"]}
                          for i in alive if i.get("profile")]
    defaults = ask("metadata defaults", "ec2", "get-instance-metadata-defaults", query="AccountLevel.{tokens:HttpTokens,hop:HttpPutResponseHopLimit}")
    f["new_instances_default_tokens"] = ((defaults or {}).get("tokens") or "not set") if good(defaults) else None

    rules = ask("security group rules", "ec2", "describe-security-group-rules", query=(
        "SecurityGroupRules[?IsEgress==`false` && (CidrIpv4==`0.0.0.0/0` || CidrIpv6==`::/0`)]"
        ".{id:SecurityGroupRuleId,group:GroupId,v4:CidrIpv4,v6:CidrIpv6,proto:IpProtocol,first:FromPort,last:ToPort}"))
    f["ingress_rules_open_to_any_address"] = None
    if good(rules):
        rules = rules or []
        aws.save("ec2-ingress-rules-open-to-any-address", rules, region)
        for r in rules:
            r["instances_using_this_group"] = None if in_use is None else in_use.get(r.get("group"), 0)
        web = [r for r in rules if r.get("proto") == "tcp" and r.get("first") == r.get("last") and r.get("first") in (80, 443)]
        f["ingress_rules_open_to_any_address"] = {"web_tcp_80_443": len(web), "other": [r for r in rules if r not in web]}

    f["lambda"] = None
    if not opts.skip_lambda:
        functions = ask("Lambda functions", "lambda", "list-functions", query="Functions[].FunctionName")
        if good(functions):
            functions, urls, bad = functions or [], [], 0
            for name in functions[:MAX_FUNCTIONS]:
                got = aws.call("lambda", "list-function-url-configs", "--function-name", name, region=region, label="Lambda function URLs",
                               query="FunctionUrlConfigs[].{arn:FunctionArn,auth:AuthType,created:CreationTime}")
                if good(got):
                    urls += [{"function": name, **cfg} for cfg in got or []]
                else:
                    bad += 1
            aws.save("lambda-function-urls", urls, region)
            f["lambda"] = {"functions_discovered": len(functions), "url_checks_failed": bad,
                           "url_checks_skipped": max(len(functions) - MAX_FUNCTIONS, 0),
                           "urls_with_auth_none": sorted({u["function"] for u in urls if u.get("auth") == "NONE"}),
                           "name_markers": sorted({n for n in functions if MARKER.search(n)})}
            if bad or len(functions) > MAX_FUNCTIONS:
                missing.append("some Lambda function URLs")

    vaults = ask("backup vaults", "backup", "list-backup-vaults", query=(
        "BackupVaultList[].{name:BackupVaultName,type:VaultType,locked:Locked,lockDate:LockDate,minDays:MinRetentionDays,"
        "maxDays:MaxRetentionDays,points:NumberOfRecoveryPoints}"))
    plans = ask("backup plans", "backup", "list-backup-plans", query="BackupPlansList[].{name:BackupPlanName,lastRun:LastExecutionDate}")
    f["backup"] = None
    if good(vaults):
        vaults = vaults or []
        for v in vaults:
            passed = days_since(v.get("lockDate"), now)
            if v.get("type") == "LOGICALLY_AIR_GAPPED_BACKUP_VAULT":
                v["protection"] = "air-gapped"
            elif v.get("locked") and passed is not None and passed >= 0:
                v["protection"] = "compliance lock"
            elif v.get("locked"):
                v["protection"] = "lock that can still be removed"
            else:
                v["protection"] = "none"
        aws.save("backup", {"vaults": vaults, "plans": plans if good(plans) else None}, region)
        strong = [v for v in vaults if v["protection"] in ("air-gapped", "compliance lock")]
        f["backup"] = {"vaults": len(vaults), "vaults_air_gapped_or_compliance_locked": len(strong),
                       "recovery_points_in_those_vaults": sum(v.get("points") or 0 for v in strong),
                       "recovery_points_in_other_vaults": sum(v.get("points") or 0 for v in vaults if v not in strong),
                       "plans": len(plans or []) if good(plans) else None}

    snaps = ask("EBS snapshots", "ec2", "describe-snapshots", "--owner-ids", "self", query="{count:length(Snapshots),newest:max(Snapshots[].StartTime)}")
    dbs = ask("RDS instances", "rds", "describe-db-instances", query="DBInstances[].{engine:Engine,backupDays:BackupRetentionPeriod,public:PubliclyAccessible}")
    f["other_backups"] = {
        "ebs_snapshots": snaps if good(snaps) else None,
        "rds_instances": len(dbs or []) if good(dbs) else None,
        "rds_instances_without_automated_backups": sum(1 for d in dbs or [] if not d.get("backupDays")) if good(dbs) else None,
    }
    f["rds_instances_publicly_accessible"] = sum(1 for d in dbs or [] if d.get("public")) if good(dbs) else None

    alarms = ask("alarms", "cloudwatch", "describe-alarms", query=(
        "{metric:MetricAlarms[].{name:AlarmName,enabled:ActionsEnabled,actions:length(AlarmActions || `[]`)},"
        "composite:CompositeAlarms[].{name:AlarmName,enabled:ActionsEnabled,actions:length(AlarmActions || `[]`)}}"))
    filters = ask("log metric filters", "logs", "describe-metric-filters", query="metricFilters[].{name:filterName,group:logGroupName}")
    evrules = ask("event rules", "events", "list-rules", query="Rules[].{name:Name,state:State,pattern:EventPattern}")
    subs = ask("subscriptions", "sns", "list-subscriptions", query="Subscriptions[].{protocol:Protocol,arn:SubscriptionArn}")
    leads = {"alarms_with_enabled_actions": None, "log_metric_filters": None,
             "enabled_default_bus_rules_on_guardduty_or_securityhub": None, "confirmed_subscriptions_by_protocol": None}
    if good(alarms) and alarms:
        both = (alarms.get("metric") or []) + (alarms.get("composite") or [])
        leads["alarms_with_enabled_actions"] = sum(1 for a in both if a.get("enabled") and a.get("actions"))
    if good(filters):
        leads["log_metric_filters"] = len(filters or [])
    if good(evrules):
        leads["enabled_default_bus_rules_on_guardduty_or_securityhub"] = [
            r["name"] for r in evrules or [] if str(r.get("state", "")).startswith("ENABLED")
            and re.search(r"aws\.(guardduty|securityhub)", r.get("pattern") or "")]
    if good(subs):
        tally = {}
        for s in subs or []:
            if s.get("arn") != "PendingConfirmation":
                tally[s["protocol"]] = tally.get(s["protocol"], 0) + 1
        leads["confirmed_subscriptions_by_protocol"] = tally
    f["alert_leads"] = leads
    aws.save("alerting", {
        "alarms": (alarms.get("metric") or []) + (alarms.get("composite") or []) if good(alarms) and alarms else None,
        "log_metric_filters": filters if good(filters) else None,
        "event_rules": [{"name": r["name"], "state": r.get("state"), "on_guardduty_or_securityhub": bool(
            re.search(r"aws\.(guardduty|securityhub)", r.get("pattern") or ""))} for r in evrules or []] if good(evrules) else None,
    }, region)

    hub = ask("Security Hub", "securityhub", "describe-hub", query="HubArn")
    f["security_hub_cspm_enabled"] = False if hub is ABSENT else bool(hub) if good(hub) else None
    analyzers = ask("Access Analyzer", "accessanalyzer", "list-analyzers", query="analyzers[].{type:type,status:status}")
    f["access_analyzers_active"] = sorted({a["type"] for a in analyzers or [] if a.get("status") == "ACTIVE"}) if good(analyzers) else None
    bedrock = aws.call("bedrock", "get-model-invocation-logging-configuration", region=region, query="loggingConfig != `null`",
                       label="Bedrock invocation logging")
    f["bedrock_invocation_logging_config_present"] = bedrock if good(bedrock) else None

    if not opts.skip_events:
        events_part(aws, region, since, until, f, missing)
    f["not_checked"] = sorted(set(missing))
    print(f"  {region}: done", file=sys.stderr, flush=True)
    return f


def events_part(aws, region, since, until, f, missing):
    names = REGIONAL_EVENTS + (IAM_EVENTS if region == "us-east-1" else [])
    events, cut, failed = lookups(aws, region, names, since, until)
    aws.save("recent-management-events", events, region)
    counts = {}
    for ev in events:
        kind = "succeeded" if ev["outcome"] == "success" else "failed"
        counts.setdefault(ev["event"], {"succeeded": 0, "failed": 0})[kind] += 1
    f["recent_events"] = counts
    f["recent_events_distinct_callers"] = len({e["who"] for e in events})
    f["recent_events_cut_at_limit"] = cut
    f["recent_events_with_marker_in_user_agent"] = [e["id"] for e in events if UA_MARKER.search(e["user_agent"])][:20]
    if failed:
        missing.append("event history for: " + ", ".join(failed))


def main():
    ap = argparse.ArgumentParser(description="Read-only AWS evidence collector for the ai-breach-readiness skill.")
    ap.add_argument("--profile", help="AWS CLI profile of a read-only audit role")
    ap.add_argument("--expect-account", help="12-digit account ID; the run stops if the credentials belong to another account")
    ap.add_argument("--regions", default="all", help='"all" (every enabled Region) or a comma-separated list')
    ap.add_argument("--days", type=int, default=90, help="how far back to look in the CloudTrail event history, 1 to 90")
    ap.add_argument("--out", help="a new folder for the evidence; it must not exist yet or must be empty")
    ap.add_argument("--skip-events", action="store_true", help="do not read the CloudTrail event history")
    ap.add_argument("--skip-lambda", action="store_true", help="do not call the Lambda API")
    opts = ap.parse_args()
    if not 1 <= opts.days <= 90:
        ap.error("--days must be between 1 and 90")
    if opts.expect_account and not re.fullmatch(r"\d{12}", opts.expect_account):
        ap.error("--expect-account must be a 12-digit account ID")

    now = dt.datetime.now(dt.timezone.utc)  # noqa: UP017
    out = Path(opts.out or f"ai-breach-evidence-{now:%Y%m%d-%H%M%S}").resolve()
    if out.exists() and any(out.iterdir()):
        sys.exit(f"Stopped: {out} already holds files. Give a new folder so that two runs do not mix.")
    out.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        out.chmod(0o700)
    aws = Aws(opts.profile, out)
    conf = subprocess.run([aws.exe, "configure", "get", "region", *(["--profile", opts.profile] if opts.profile else [])],
                          capture_output=True, check=False).stdout.decode().strip()
    home = conf or "us-east-1"
    facts = {"collected_at": now.isoformat(timespec="seconds"), "lookback_days": opts.days, "not_checked": [],
             "limits": "one account, commercial AWS partition, configuration and management events only"}
    account, buckets = collect_global(aws, home, now, facts, opts.expect_account)

    discovered = True
    if opts.regions == "all":
        regions = aws.call("ec2", "describe-regions", region=home, query="Regions[].RegionName", label="Region list")
        if not good(regions) or not regions:
            regions, discovered = [home], False
            facts["not_checked"].append(f"the list of enabled Regions: only {home} was read")
    else:
        regions = [r.strip() for r in opts.regions.split(",") if r.strip()]
        if not regions:
            ap.error("--regions is empty")
    regions = sorted(set(regions))
    extra = ["us-east-1"] if not opts.skip_events and "us-east-1" not in regions else []  # IAM events live there
    since = (now - dt.timedelta(days=opts.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    until = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"Reading {len(regions)} Regions, four at a time. All enabled Regions take several minutes.", file=sys.stderr, flush=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda r: (r, collect_region(aws, r, now, since, until, opts, buckets, r in extra)), regions + extra))
    # rights behind the roles that servers carry
    seen, wide_servers, unread = {}, [], 0
    for region, f in results:
        for item in f.pop("_profiles", []):
            arn = item.pop("profile")
            if arn not in seen:
                roles = aws.call("iam", "get-instance-profile", "--instance-profile-name", arn.rsplit("/", 1)[-1],
                                 query="InstanceProfile.Roles[].RoleName", label="roles of instance profiles")
                seen[arn] = None
                if good(roles):
                    got = [role_policies(aws, r) for r in roles or []]
                    if not any(g is None for g in got):
                        seen[arn] = {"roles": roles or [], "policies": sorted({n for g in got for n in g})}
            if seen[arn] is None:
                unread += 1
            elif wide(seen[arn]["policies"]):
                wide_servers.append({**item, "region": region, "instance_profile": arn.rsplit("/", 1)[-1], **seen[arn]})
    facts["instances_whose_role_has_wide_rights_by_policy_name"] = wide_servers
    if unread:
        facts["not_checked"].append(f"role policies of {unread} instances")
    results = [(r, f) for r, f in results]
    facts["regions"] = dict(results)
    facts["regions_requested"] = regions
    facts["regions_read_for_iam_event_history_only"] = extra
    facts["all_enabled_regions_covered"] = opts.regions == "all" and discovered
    full = [(r, f) for r, f in results if not f["events_only"]]
    facts["regions_with_guardduty_off"] = [r for r, f in full if f["guardduty_enabled"] is False]
    facts["regions_where_guardduty_is_unknown"] = [r for r, f in full if f["guardduty_enabled"] is None]

    trails = aws.trails
    facts["regions_with_resources_or_open_rules"] = [
        r for r, f in full if f.get("instances") or (f.get("lambda") or {}).get("functions_discovered")
        or (f.get("other_backups") or {}).get("rds_instances") or ((f.get("other_backups") or {}).get("ebs_snapshots") or {}).get("count")
        or (f.get("ingress_rules_open_to_any_address") or {}).get("other") or (f.get("backup") or {}).get("vaults")]
    facts["cloudtrail"] = {
        "trails": list(trails.values()),
        "bucket_inventory_available": buckets is not None,
        "a_single_trail_has_all_good_properties":
            any(t.get("multiRegion") and t.get("logging") and t.get("bucket_in_this_account") is False
                and t.get("validation") and not t.get("lastError") for t in trails.values()),
        "note": "a trail that logs only in a Region that was not read is missing from this list",
    }
    facts["checks_failed_or_refused"] = len(aws.errors)
    (out / "errors.json").write_text(json.dumps(aws.errors, indent=1), encoding="utf-8")
    (out / "facts.json").write_text(json.dumps(facts, indent=1, default=str, ensure_ascii=False), encoding="utf-8")
    print(f"Account ending in {account[-4:]}: {aws.calls} read-only calls in {len(regions + extra)} Regions, {len(aws.errors)} failed or refused.")
    print(f"Evidence folder: {out}")
    print("Read facts.json first. Every 'not_checked' entry there means Not visible, never Missing.")


if __name__ == "__main__":
    main()
