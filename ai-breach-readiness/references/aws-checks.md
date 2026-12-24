# What the collector reads

`scripts/collect_aws.py` runs a closed list of AWS CLI calls: `describe`, `get`, `list` and `lookup-events` operations, plus the IAM credential report. The list is the `CHECKS` table at the top of the script, and the script refuses any AWS operation outside it. The only other CLI command it runs is the local `aws configure get region`. Nothing in the account is changed.

## What stays out, and what does not

- Some APIs return more than the collector keeps. The answer of `lambda list-functions` includes environment variables, `sns list-subscriptions` includes endpoints, `account get-alternate-contact` includes a name and an e-mail address, `organizations describe-organization` includes the management account's e-mail. The collector asks the AWS CLI for named fields only (`--query`), so those values stay inside the local CLI process: they are not printed, not saved and do not reach the agent. `--skip-lambda` avoids the Lambda calls altogether.
- It never calls operations that exist to return secrets or data: `secretsmanager get-secret-value`, `ssm get-parameter`, `lambda get-function`, `s3api get-object`, `ecs describe-task-definition`, `ec2 describe-instance-attribute`.
- The evidence folder does hold account details: account ID, role, user and function names, ARNs (a session ARN can contain a person's e-mail address), role trust policies, SCP texts, and for recent management events the caller, source IP address and user agent. That is why it must stay private. In the report use the last four digits of the account ID.
- Error messages are not stored, only error codes.
- If IAM has no credential report yet, the collector asks IAM to generate one. That creates a report stored inside IAM and changes no resource. `iam.credential_report_generated_by_this_run` records it; `credential_report_time` says how old the report is (IAM reuses a report for up to four hours).
- It does not call Cost Explorer (requests there are billed) and does not run Athena or Logs Insights queries (they cost money, and Athena writes results).

## Calls

Once per account: `sts get-caller-identity`; `iam list-account-aliases`, `get-account-summary`, `get-credential-report` (and `generate-credential-report` if none exists), `list-roles`, `list-users`, `list-open-id-connect-providers`; for the calling role, for users with active keys and for roles carried by servers: `list-attached-*-policies`, `list-*-policies`, `list-groups-for-user`, `get-instance-profile` (policy names only); `organizations describe-organization`, `list-policies`, `describe-policy`; `s3control get-public-access-block`; `s3api list-buckets` (names, to tell whether a trail's bucket is in this account); `budgets describe-budgets`; `account get-alternate-contact`; `ec2 describe-regions`.

In every Region: `cloudtrail describe-trails`, and per trail `get-trail-status` and `get-event-selectors`; `guardduty list-detectors`, `get-detector`; `ec2 describe-instances`, `get-instance-metadata-defaults`, `describe-security-group-rules`, `describe-snapshots`; `rds describe-db-instances`; `lambda list-functions`, `list-function-url-configs`; `backup list-backup-vaults`, `list-backup-plans`; `cloudwatch describe-alarms`; `logs describe-metric-filters`; `events list-rules` (default event bus); `sns list-subscriptions`; `securityhub describe-hub`; `accessanalyzer list-analyzers`; `bedrock get-model-invocation-logging-configuration`; `cloudtrail lookup-events` for the event names below.

Event names looked up in every Region: `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector`, `UpdateDetector`, `CreateFunctionUrlConfig`, `DeleteFunctionUrlConfig`, `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`, `RevokeSecurityGroupIngress`, `DeleteRecoveryPoint`, `ScheduleKeyDeletion`, `DeleteModelInvocationLoggingConfiguration`. In `us-east-1`, where IAM events are recorded in the commercial partition, also: `CreateUser`, `DeleteUser`, `CreateAccessKey`, `UpdateAccessKey`, `DeleteAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `AttachUserPolicy`, `PutUserPolicy`, `AddUserToGroup`, `AttachGroupPolicy`, `AttachRolePolicy`, `PutRolePolicy`, `CreatePolicyVersion`, `UpdateAssumeRolePolicy`, `CreateRole`, `DeleteRole`, `DeactivateMFADevice`. When `us-east-1` is not among the requested Regions, only its event history is read (`regions_read_for_iam_event_history_only`).

## Reading the output

- `facts.json` first. Lists in it point to raw answers in `global/` or in the Region's folder.
- **For counts, flags and lists, `null` means the check could not be read.** `not_checked` (in the root and in each Region) names those checks, and `errors.json` gives the error code under the same label. `null` or a `not_checked` entry is Not visible, never Missing. `false`, `0` and empty lists come only from calls that succeeded. A few descriptive fields are `null` simply because there is nothing to show: `identity.account_alias`, dates such as `password_last_used_days`, `lastError`, the `v4` or `v6` side of a rule, `organization.scp_text_mentions` when no SCP text was read.
- With the AWS managed policy `SecurityAudit` two checks were refused in a test run: budgets (add `AWSBudgetsReadOnlyAccess` to see them) and SCPs from a member account.
- `identity.role_policies` lists the policies of the role the check ran with. `role_is_read_only_by_policy_names` is true only when all of them are `SecurityAudit`, `ViewOnlyAccess`, `ReadOnlyAccess` or `AWSBudgetsReadOnlyAccess` and there is no inline policy. Note that `ReadOnlyAccess` can read data (S3 objects, for example); `SecurityAudit` is the narrower choice.
- Rights are judged by policy names: `AdministratorAccess`, `PowerUserAccess`, `IAMFullAccess` and anything ending in `FullAccess` count as wide. An entry starting with `inline:` is a policy whose contents were not read.
- Credential report: `never_used` is true when AWS has no last-used date for the key. `last_used_days` is `null` in that case and also when the date is unknown.
- `recent_events` counts succeeded and failed calls per event name, `recent_events_distinct_callers` says how many identities made them. `recent_events_cut_at_limit` names events where 100 entries were reached and older ones were not read. `recent-management-events.json` is sorted by time; each entry has the CloudTrail event ID, and a `CreateRole` entry keeps the start of the trust policy the role was created with. By default the last 90 days are read.
- `cloudtrail.trails` lists each trail once; its raw answer is in the folder of the trail's home Region. A trail that logs only in a Region that was not read is missing.
- `names.created_within_lookback_and_still_present` lists users and roles created in the period that still exist. Those created and deleted since appear only in the events.
- `regions_with_resources_or_open_rules` names the Regions that have servers, functions, databases, snapshots, backup vaults or open rules.
- `regions.*.lambda` is `null` when `--skip-lambda` was used or the function list could not be read. Only the first 300 functions per Region are checked for URLs (`url_checks_skipped`).
- Limits: one account, the commercial partition, the default event bus, AWS Backup plus EBS snapshots and RDS automated backups.

## Without Python

The collector needs Python because it filters answers before anything is saved. If Python cannot be installed, do not rebuild the collector from single commands. Run only these, exactly as written (add `--profile <name> --output json --no-cli-pager`), and mark everything else Not visible:

```
aws sts get-caller-identity
aws iam get-account-summary --query SummaryMap
aws cloudtrail describe-trails --query "trailList[].{name:Name,home:HomeRegion,multiRegion:IsMultiRegionTrail,org:IsOrganizationTrail,validation:LogFileValidationEnabled}"
aws guardduty list-detectors --region <region>
aws ec2 describe-instances --region <region> --query "Reservations[].Instances[].{id:InstanceId,state:State.Name,tokens:MetadataOptions.HttpTokens}"
aws ec2 describe-security-group-rules --region <region> --query "SecurityGroupRules[?IsEgress==`false` && (CidrIpv4==`0.0.0.0/0` || CidrIpv6==`::/0`)].{group:GroupId,proto:IpProtocol,first:FromPort,last:ToPort}"
aws backup list-backup-vaults --region <region> --query "BackupVaultList[].{type:VaultType,locked:Locked,lockDate:LockDate,points:NumberOfRecoveryPoints}"
```

The backtick quoting above is for a POSIX shell with the query in double quotes; in PowerShell put the query in single quotes.
