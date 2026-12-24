# The eight measures: what to look at and how to judge

The numbering and order follow the overview "The AI breach epidemic". Fact names refer to `facts.json`; `regions.*` means the same key in every Region that was read in full; `regions_with_resources_or_open_rules` names the Regions worth opening first. A count, flag or list that is `null` was not readable: treat it as Not visible. A collector fact is a lead, not a verdict: the judging rules below say what else is needed.

Contents: Top-of-account exposures · 0 Logs and monitoring · 1 Kill switch · 2 Decoys · 3 Easy ways in · 4 Agents against agents · 5 Guardrails above the administrator · 6 Backups and a clean rebuild · 7 Partners · Questions for the person

## Top-of-account exposures

Report these before the numbered measures because they undo all of them.

- `iam.root.access_keys_present` is `true`.
- `iam.root.password_present` is `true` and `iam.root.mfa_enabled` is `false`. In a member account of an organization the root user often has a password nobody uses; the fix there is either MFA or removing root credentials centrally from the management account. Say which applies only if the person knows.
- `trust.statements_with_wildcard_principal` is not empty. Each entry needs a person to read the statement's condition: with `has_condition` false anyone can assume the role.
- `iam.users_with_active_keys_and_wide_rights` and `instances_whose_role_has_wide_rights_by_policy_name` (both in the root of the file). A long-lived key or a server role with administrator or full-access policies is what an attacking agent hopes to find. Rights are judged by policy names only, so an inline policy (`inline:` prefix) may hide more.
- `identity.role_is_read_only_by_policy_names` is not `true` for the role this check ran with.

If one of these facts is `null`, write "not checked", not "none found".

## 0. Logs and monitoring

Why: without logs an attack can be neither detected, investigated nor contained, and every later measure depends on an alert that reaches a person.

Look at:
- `cloudtrail.trails`, one entry per trail. A good trail is `multiRegion`, `logging`, has a recent `lastDelivery` with no `lastError`, `validation` on, and `bucket_in_this_account` false (the copy lives elsewhere). `cloudtrail.a_single_trail_has_all_good_properties` says whether one trail has all of that except the freshness of `lastDelivery`, which you read yourself. The built-in event history is not a substitute: it keeps 90 days and sits in the same account.
- `s3_data_event_selector_present` on a trail is only a hint that some S3 data events are selected. Reads of S3 objects are recorded only as data events, which are off by default and billed separately. Which buckets matter and whether their reads are covered is question 9.
- `regions_with_guardduty_off`, `regions_where_guardduty_is_unknown`, `regions.*.guardduty_features_on`. AWS advises GuardDuty in every account and Region. Its correlation of signals works on the basic sources by default; protection plans add coverage for the services in use.
- `regions.*.alert_leads` and `regions.*.security_hub_cspm_enabled` (names are in each Region's `alerting.json`). Alarms, rules and subscriptions are leads only: an alarm may watch costs, a rule may be a managed one that goes nowhere. They do not show that security findings reach a person.
- `account.security_contact_set`. AWS sends security notices to the alternate security contact.

Judge:
- In place: a trail with all the properties above, GuardDuty on in every Region read, and the person confirms a route from findings to people with a test alert on record.
- Partial: logging is there but detection is off, or the alert route is missing or unconfirmed (question 6).
- Missing: no logging trail at all.
- Not visible from configuration: whether the alert wakes someone at night, and EDR on servers.

Next steps, in order: trail for all Regions delivered to a separate account; GuardDuty in every Region; route findings to people; data events for the buckets that matter; send a harmless test alert and watch it arrive.

## 1. Kill switch

Why: an agent needs hours; approvals at night take longer. A prepared, tested way to cut access is the main safety net while the defense depends on people.

Configuration shows almost nothing here. A role named like `break-glass` or `emergency` in `global/iam-roles-trust.json` is a hint, no more. The proof is a recorded drill.

Judge from the person's answers to questions 1 to 4 below: In place only if all four have written answers and a drill is on record. Partial if some exist. Missing if the answer is "we would figure it out". Not visible if nobody answered.

AWS details to include in the recommendation, because they are easy to get wrong:
- A long-lived key of an IAM user is stopped by deactivating the key. Revoking role sessions does not affect it. Temporary sessions created with that key need to be dealt with separately.
- For a role, first stop new sessions through the compromised path (narrow the trust policy; for a server's role isolate the instance or detach its instance profile), then revoke the sessions already issued. Revocation also hits legitimate jobs that use the role. Isolating a server does not cancel credentials it already handed out. Roles created by IAM Identity Center are managed there, not in IAM.
- Afterwards fix the way the credentials were taken, look for other ways in left behind, and rotate every secret the key or role could read. Treat containment that nobody verified as incomplete.

## 2. Decoys

Why: a decoy is a key, a secret or an address with no permissions and no data that nobody on your side touches. Any use is a precise signal. Agents try everything, so they trip decoys.

Decoys look like ordinary resources on purpose, so configuration cannot list them. Judge from the person's answer to question 5: In place if decoys exist and a test alert is on record; Partial if decoys exist but nobody has seen the alert arrive; Missing if the person says there are none; Not visible if nobody answered. Remind the person that this check itself may trip them.

Recommend, in this order of ease: a decoy secret in Secrets Manager with an alert on reading it (reads appear in CloudTrail management events); a decoy IAM user with a key and no permissions, kept in private places only; a stub at an old address that records requests. Cautions to pass on: never put a real key in a public place; an S3 decoy is silent unless object reads are recorded for that bucket; keep exclusions for your own tools narrow, because a compromised tool would hide behind them; a decoy reports an attack and does not stop it.

## 3. Easy ways in

Why: in the cases AWS handled, nearly half began with a leaked long-lived key and about a third with credentials taken from the instance metadata service.

Look at:
- `iam.active_keys`: every active long-lived key with its age, last use, the flags `older_than_90_days` and `unused_90_days_or_never`, and the `policies` behind it. Also `iam.console_users_without_mfa`. Every long-lived key is a candidate for replacement with a role or short-lived credentials. Last-used data has gaps (it is a snapshot, and some uses, such as SMTP credentials derived from a key, may not show), so an unused-looking key is deactivated only after its owner confirms.
- `regions.*.instances_allowing_imdsv1`, `instances_with_pending_metadata_change`, `new_instances_default_tokens` (`not set` means the account has no default, so a new instance may allow IMDSv1 unless its launch settings say otherwise). Instances should require IMDSv2; before changing, the hop limit for containers must be checked. IMDSv2 does not stop code that already runs on the server, so AWS also advises denying the use of instance role credentials from outside their VPC (condition keys such as `aws:EC2InstanceSourceVPC`), tested before it is applied.
- `trust.statements_trusting_oidc`. `sub` is `exact` when the role names specific repositories, branches or environments; `wildcard` or `missing` means other repositories or branches may assume the role; `review` means the condition uses an operator a person has to read. `aud_checked` should be true. An exact subject still has to be the intended one: show `sub_values` to the person.
- `regions.*.ingress_rules_open_to_any_address.other` (everything except TCP 80 and 443, IPv4 and IPv6; `instances_using_this_group` says how many servers carry the rule), `regions.*.lambda.urls_with_auth_none`, `regions.*.rds_instances_publicly_accessible`, `account.s3_block_public_access` (`all four on`, `some off` or `not configured`). These are candidates: a rule or a URL setting alone does not prove that something is reachable or callable. Say "open by configuration" and ask what is behind it.

Judge: In place if there are no long-lived keys or only a few justified ones with narrow rights, IMDSv2 is required, OIDC trust is exact and nothing but web ports is open by configuration. Missing if a long-lived key or a server role has wide rights, or an administration or database port is open to any address on a server in use. Partial for anything in between.

Next steps: deal with wide-rights keys and server roles first; deactivate keys their owners confirm as unused; when a key was ever in a repository, image or build log, revoke and rotate it first and only then remove it; move workloads to roles; require IMDSv2; tighten OIDC conditions; close or isolate what faces the internet.

## 4. Agents against agents

Why: people cannot work through thousands of events in hours. The roles to look for: guardrails that block the irreversible, a read-only AI agent that reads logs around the clock, simple tested automation that deactivates a compromised key or isolates a server, and a person who decides on taking a service offline.

Configuration gives leads only: `regions.*.guardduty_enabled`, `regions.*.alert_leads.enabled_default_bus_rules_on_guardduty_or_securityhub`. Judge from the answer to question 6: In place needs continuous reading of logs without a person and at least one tested automatic containment action. Partial if one of the two exists. Missing if the person says neither exists. Not visible if nobody answered: other tools may do this outside AWS.

Cautions to pass on: an agent that reads logs must stay read-only and see no secret values, because log text can carry an attacker's instructions; containment belongs to simple tested automation or to a service that asks a person first. AWS services to mention by what they do: GuardDuty Investigation (preview) analyzes findings on request and changes nothing; Continuum for threats (gated preview in a few Regions) quarantines credentials and isolates instances, at first with a person approving each action.

## 5. Guardrails above the administrator

Why: with stolen administrator rights an attacker turns off logs, creates keys and deletes backups. Organization-level policies stop that even for an account administrator.

Look at `organization.*`. From a member account SCPs are not readable: `custom_scps_listed` is `null` and the status is Not visible, with a note on which account to run the check from. When SCPs are readable, `scp_text_mentions` only says that the action names occur somewhere in the policy texts. It does not show that a policy denies them, is attached to this account or has no exceptions, so it never supports In place on its own. `organization.this_is_management_account`: SCPs do not apply to the management account or to service-linked roles, so workloads there are unprotected by them.

Spending: `account.budgets` (`null` under `SecurityAudit`) and `regions.*.bedrock_invocation_logging_config_present` are hints. Whether Amazon Bedrock is used at all is question 9.

Judge: In place only when an organization reviewer confirms that the policies in effect for this account deny at least turning off logging and creating long-lived keys, and workloads do not run in the management account. Otherwise Partial or Not visible.

Next steps: deny stopping or deleting trails, deleting GuardDuty detectors, creating new long-lived keys and deleting backups, each tested on a separate group of accounts first; where Amazon Bedrock is not used, deny it with an SCP, and where it is, set budget and cost anomaly alerts and decide deliberately what invocation logging may record, because stolen keys are spent on AI services.

## 6. Backups and a clean rebuild

Why: after a deep intrusion a running system cannot be cleaned with confidence. Victims rebuilt from scratch, and one secret left unrotated was enough for a second breach.

Look at `regions.*.backup`: `vaults_air_gapped_or_compliance_locked` and `recovery_points_in_those_vaults` count only vaults whose protection cannot be removed (a logically air-gapped vault, or a vault lock whose grace period has passed). `regions.*.other_backups` shows EBS snapshots and RDS automated backups as leads. Backups made by other tools are not visible.

Judge from the facts and question 7: In place if backups exist that production credentials cannot delete and a restore into a clean account is on record. Partial if backups exist but can be deleted from production or were never restored; EBS snapshots and RDS automated backups in the same account are of this kind, so name the age of the newest one. Missing only if the person confirms there are none. With no backups visible and no answer, the status is Not visible, not Missing: backups may live in another tool or account.

Cautions: a logically air-gapped vault is locked in compliance mode, so the retention period cannot be shortened later; share it in advance for recovery from another account.

## 7. Partners and external connections

Why: a breach travels along connections in both directions.

Look at `trust.statements_trusting_other_accounts` (`trust.roles_checked` roles were read; `trust.statements_trusting_saml_or_other_federation` counts sign-in federation such as IAM Identity Center, for the person to recognize). For each: is the other account yours (compare with `organization.management_account` and ask), is the role still needed, and for a third party is `external_id_required` true? An external ID is a control for third-party access, not a requirement for your own accounts. `regions.*.access_analyzers_active` only says an analyzer exists here; an organization-wide analyzer lives in another account and is not visible, and findings are not read.

Judge from the facts and question 8: In place if every external trust is known, justified and has an owner and a way to cut it. Partial if the trusts are known but there is no list or contact. Not visible if nobody answered. Connections outside AWS (SaaS, OAuth apps, CI integrations) are always Not visible to this check.

## Questions for the person

Ask these once, together. They cover what configuration cannot show.

1. Is there an on-call person and a backup for every night and weekend, with the right to act without approval?
2. What may they stop on their own (credentials, builds, a partner connection), and what needs a second person?
3. Are there tested commands and access that do not depend on the system under attack? When was the last drill?
4. What is checked before a restart, and who approves it?
5. Are there decoys, and has anyone tripped one on purpose to see the alert arrive?
6. Who receives security alerts at night, when did a test alert last reach them, and does anything read your logs or contain a key without a person?
7. Can production credentials delete your backups, and when did you last restore into a clean account?
8. Is there one list of external connections with an owner, a way to switch off each one alone and a weekend contact at the other side?
9. Which buckets hold data whose reads you would need to prove, and is Amazon Bedrock used in this account?
