# Signs of an attacking agent

Use this before judging the measures. Sources are named in brackets; the full references are in the overview "The AI breach epidemic". The collector covers only what the CloudTrail event history and resource names show, so each group says where to look and what stays out of sight.

## A. Access that your own pipeline did not create

These show where an attacker could still get in.

- Users, access keys, roles, role trust policies and policies that were created, changed or deleted. Look at `recent-management-events.json` in the `us-east-1` folder (IAM events are recorded there): `CreateUser`, `CreateAccessKey`, `UpdateAccessKey`, `CreateLoginProfile`, `CreateRole`, `UpdateAssumeRolePolicy`, `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `AddUserToGroup`, `AttachGroupPolicy`, `CreatePolicyVersion`, `DeactivateMFADevice`, and `DeleteUser`, `DeleteAccessKey`, `DeleteRole`. Something created and deleted within minutes deserves the same question as something that stayed. For each: who did it, from which address, with which tool, and does the person recognize it?
- New public entry points: `CreateFunctionUrlConfig`, `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules` (and their removal: `DeleteFunctionUrlConfig`, `RevokeSecurityGroupIngress`), and the current state in `regions.*.lambda.urls_with_auth_none` and `ingress_rules_open_to_any_address`.
- Names created in the period that still exist: `names.created_within_lookback_and_still_present`.
- Not visible to this check: changed function code, containers that mount the server's disk, added SSH keys, new CI runners, webhooks, OAuth applications. [AWS, Wiz, Barracuda, FBI]

## B. Behavior

These stay useful even when the tool is renamed.

- Logging or detection narrowed or turned off: `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector`, `UpdateDetector`, `DeleteModelInvocationLoggingConfiguration`. Backups or keys being destroyed: `DeleteRecoveryPoint`, `ScheduleKeyDeletion`. Changes to an organization trail are recorded in the management account and are not visible from a member account.
- The same identity doing many different sensitive things within minutes. The events file is sorted by time, and `recent_events_distinct_callers` says how many identities are involved.
- Count succeeded and failed calls separately: a run of failed attempts is a sign of its own.
- Not visible to this check, so hand these to the person as questions for their own tools: a key that came back to life after months of silence (the credential report is a snapshot and cannot show it); a burst of access-denied errors from one key or role; EC2 calls with the `DryRun` flag; credentials of a server role used from outside the cloud; a spike in reads of secret values; servers calling AI model APIs the organization does not use; unexpected spending on AI services. [Wiz, Datadog, Unit 42, Google, FBI, Amazon]

## C. Names and markers

Easy to search for and easy for an operator to change.

- ARTEX numbers every task and often writes the number into what it creates: the letter `i` followed by digits, such as `i34211` or `pentest-i004211`. [Zafran, Wiz, Threat Landscape]
- Names that start with `artex`, `artx` or `arx` and a number; `probe` followed by four or five digits; the words `pentest` and `recon`. Another tool, CyberStrikeAI, left `csai-` on roles. [AWS, Zafran, Wiz]
- User-Agent strings that contain `artex` or `artx`, or words such as "pentest" and "security-scan". [FBI, AWS, WorkOS]
- The collector applies these patterns to user, role, function and instance names (`names.marker_matches`, `regions.*.lambda.name_markers`, `instance_name_markers`) and to user agents in recent events (`recent_events_with_marker_in_user_agent`, a list of event IDs).

## D. How to read the result

- A match in group C is a reason to look closer, not proof, and it does not show that an AI agent was involved: legitimate penetration tests use the same words. It becomes convincing together with signs from groups A and B.
- No match proves nothing. Operators rename what the tool creates, and a model used without such a framework leaves no task numbers.
- The event history holds management events for at most 90 days, and at most 100 entries per event name are read (`recent_events_cut_at_limit`). Data reads, network traffic and application logs are outside it.
- Attribute activity to a person, a pipeline or a tool only when the person confirms it or something else corroborates it.
- If the rule in Step 3 of SKILL.md is met: put it in the first line of the answer with the time, the Region, the event ID and what was done. Do not deactivate, delete or rotate anything. The person starts their incident process; the order AWS gives is contain the credential, fix the way it was taken, look for other access left behind, then rotate every secret that identity could read.
