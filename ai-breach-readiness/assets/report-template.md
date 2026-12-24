# AI breach readiness: <account alias, or the last four digits of the account ID>

<Only when the rule in Step 3 is met, directly under the title:>
> **Possible active breach.** <what, when, Region, event ID>. Start your incident process before reading the rest.

<Otherwise, if anything could not be attributed:>
> **Unexplained changes, confirm these first.** Nobody has confirmed them yet. <Group the events into episodes, one line each: what was done, when, by which role or user, how many events, one event ID as a handle.>

Checked on <date> with the role <role name> (<its policies>). Account ID confirmed by the person: <yes / no>. Regions: <"all enabled" or the list, plus "us-east-1 for IAM events only" if that applied>. Events of the last <N> days. Read-only: nothing was changed.

## Summary

<Three to five sentences a manager can read: where the account stands, the biggest gap, and what the check could not see.>

**Do first** (three to five steps; details and the rest of the steps are under Findings):
1. <step> — <why in one line>. Done when: <observable result>.
2. <step> — <why>. Done when: <...>.
3. <step> — <why>. Done when: <...>.

## Status by measure

| # | Measure | Status | What it rests on | Next step |
|---|---|---|---|---|
| 0 | Logs and monitoring | In place / Partial / Missing / Not visible | configuration / log / test record / answer of <person> / no answer | <one line> |
| 1 | Kill switch | | | |
| 2 | Decoys | | | |
| 3 | Easy ways in | | | |
| 4 | Agents against agents | | | |
| 5 | Guardrails above the administrator | | | |
| 6 | Backups and a clean rebuild | | | |
| 7 | Partners and external connections | | | |

## Top-of-account exposures

<Root access keys, root password without MFA, wildcard trust, long-lived keys and server roles with wide rights, the role this check ran with. State each one here in full and refer to it from the measure it belongs to. If nothing: "None observed in the checks that completed", and name any of these checks that did not complete.>

## Findings

<One short section per measure, in order. For each finding: what was found, the evidence (file and field, or the person's answer), why it matters in one line, and what to do. Then "Done when": the observable result that shows the step is finished.>

### 0. Logs and monitoring
- **Found:** ...
- **Evidence:** `facts.json` → `cloudtrail.trails`; `eu-north-1/cloudtrail-trail-<name>.json`
- **Do:** ...
- **Done when:** ...

<...measures 1 to 7 in the same shape...>

## Signs of an attacking agent

<What was looked at (event names, period, Regions, name patterns), what was found with succeeded and failed calls counted separately, what the person attributed to their own work, and what remains unexplained. State plainly that no match does not prove the account is clean.>

## Questions only people can answer

<The questions from references/measures.md that got no answer, as a short list to take to the team.>

## Decisions for the service owner

<Adapt each decision to what was found; drop one that is already settled.>
1. Who may cut access at night and on weekends without asking for approval.
2. How much downtime customers can accept, and what must be checked before a restart.
3. What a defensive agent may read, and which containment actions automation may run without a person.
4. A separate account for backups and logs.
5. A date for retiring long-lived keys, and contacts at partners for revoking access.

## What this check did not see

<Every `not_checked` entry and why (refused, failed, skipped), Regions or accounts not covered, and the standing limits: one account, configuration and management events only, rights judged by policy names, no drill was run.>

## Evidence

<Path to the evidence folder and the command that produced it. Remind the person to keep both private.>

---

Names to use when the report is written in Russian, as in the overview:

- Statuses: In place = "Есть", Partial = "Частично", Missing = "Нет", Not visible = "Не видно".
- Measures: 0 "Журналы и мониторинг", 1 "Рубильник", 2 "Приманки", 3 "Лёгкие входы", 4 "Агенты против агентов", 5 "Запреты выше администратора", 6 "Копии и чистая пересборка", 7 "Партнёры и внешние связи".
- Title: "Готовность к ИИ-взломам: <аккаунт>". First line: "Проверено <дата>, роль <имя> (<политики>). Номер аккаунта подтверждён человеком: да / нет. Регионы: ... События за последние <N> дней. Только чтение: ничего не менялось."
- Banners: "Возможен действующий взлом." and "Необъяснённые изменения, сначала подтвердите их."
- Sections: "Сводка", "Сделать первым", "Статус по мерам", "Уязвимые места верхнего уровня", "Находки", "Признаки атакующего агента", "Вопросы, на которые могут ответить только люди", "Решения владельца сервиса", "Чего проверка не увидела", "Данные проверки".
- Table columns: "Мера", "Статус", "На чём основано", "Следующий шаг". Basis: "настройки", "журнал", "запись об учении", "ответ <кого>", "ответа нет".
- Finding labels: "Найдено", "Где видно", "Что сделать", "Готово, когда". Nothing found: "В завершённых проверках не обнаружено".

Delete this block from the finished report.
