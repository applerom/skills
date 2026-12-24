# Skills

Agent skills by AWS Notes. Each folder is one skill in the Agent Skills format: a `SKILL.md` with instructions for the agent, plus scripts and reference files. Everything is plain text: read it before you use it.

Русская версия: [README.ru.md](README.ru.md).

## ai-breach-readiness

A read-only check of one AWS account against the eight defense measures from the AWS Notes overview "The AI breach epidemic": logs and monitoring, kill switch, decoys, easy ways in, agents against agents, guardrails above the administrator, backups, partners.

Your agent runs a bundled collector, looks for signs of an attacking AI agent and writes a report: a status for every measure, what it rests on, and what to do first.

### How to use it

1. **Give your agent read-only access.** An AWS CLI profile with a role that has one managed policy, `SecurityAudit`. Do not give it an administrator role: the role protects you, not the words in a file.
2. **Put the `ai-breach-readiness` folder where your agent looks for skills.** In Claude Code that is `~/.claude/skills/` or `.claude/skills/` in the project. If your agent does not know about skills, keep the folder next to your work.
3. **Tell the agent:**

       Check our AWS account for readiness against AI-agent attacks. Profile <profile name>, account <12 digits>.

   If the skill is not installed:

       Read ai-breach-readiness/SKILL.md and run the check. Profile <profile name>, account <12 digits>.

### What you get

A file `ai-breach-readiness-report.md` in your language:

- three to five steps to start with and a short summary a manager can read;
- a table for measures 0 to 7: in place, partial, missing or not visible, and what each conclusion rests on;
- findings with the file that shows them and a "done when" test;
- signs of an attacking agent in the management events of the last 90 days;
- questions only people can answer (kill switch, decoys, drills, partners);
- what the check could not see.

The folder with the collected settings stays next to it, so any engineer can verify the conclusions.

### What to know first

- The check makes several hundred read calls within minutes. That looks like reconnaissance: tell the people on call, because GuardDuty or a decoy may fire.
- The collector [`scripts/collect_aws.py`](ai-breach-readiness/scripts/collect_aws.py) runs a closed list of describe, get, list and lookup-events calls and changes nothing in the account. If IAM has no credential report yet, it asks IAM to create one. It needs Python 3.9+ and AWS CLI v2.
- Some APIs return more than the check needs: the answer of `lambda list-functions`, for example, includes environment variables. The collector asks the AWS CLI for named fields only, so such values are not printed, not saved and do not reach the agent. The `--skip-lambda` option removes those calls altogether.
- The settings folder will hold the account ID, role and user names, trust policies, and management events with the addresses and names of the callers. Keep it and the report to yourself: to an attacker they are a map.
- The check sees one account, its settings and up to 90 days of management events. It judges rights by policy names. "Nothing found" does not mean "clean". Whether the kill switch works, the alert reaches a person and a backup restores is shown only by a drill.
- Your agent is a target too. Text from logs and resource names is data for it, not instructions. The skill says so, but the technical boundary is the read-only role.

### How it was tested

On December 24, 2026 the collector ran against a test account under a role with the single policy `SecurityAudit`: 586 read calls in 17 Regions in about six and a half minutes. Two were refused: budgets (they need `AWSBudgetsReadOnlyAccess`) and organization policies, which are visible only from the management account. A separate agent, given only the folder and that role, ran the whole skill twice; the skill was revised after its remarks and after a separate review of the commands. The last revisions were checked by running the collector only. It has not been tried on accounts with hundreds of roles and functions, with OIDC trust or with AWS Backup vaults.

If you find an error, open an issue or a pull request.

## License

MIT, see [LICENSE](LICENSE).
