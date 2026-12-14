# Why was the agent allowed to do that?

**In one minute:** A tool result tells us what happened. An approval record tells us what someone authorized. Causal Memory Layer (CML) can audit the links between such records; a successful tool result alone cannot establish authorization.

## Two records, one outcome

Imagine a test mail service returns `sent` twice for the same synthetic message to `reviewer@example.invalid`. The two rows below are separate example traces, not two actual sends.

| Trace | Same observed outcome | What an auditor can check |
| --- | --- | --- |
| A | `send-42 → sent` | `send-42` points to `approve-42`. The recorded approval covers that recipient and that message. The link can be evaluated under the applicable audit rules. |
| B | `send-42 → sent` | `send-42` points to `approve-42`, but the approval record is absent. The trace cannot substantiate the claimed authorization. |

This comparison changes only whether the approval record is present. It does not say that removing the record would stop the mail service from returning `sent`. And an existing parent is not automatically enough: a request to *draft* an email does not authorize *sending* it.

### Try it

From a checkout of this repository, with Python 3.10 or later in a virtual environment:

```bash
python -m pip install -e .
python examples/crewai_style_causal_audit.py
python examples/agent_approval_lineage_audit.py
```

- The [first example](../../examples/crewai_style_causal_audit.py) records a synthetic send with a reference to a nonexistent parent. Look for `CML-AUDIT-R1-MISSING_PARENT`. It models a CrewAI-style trace; it is not an official CrewAI integration.
- The [second example](../../examples/agent_approval_lineage_audit.py) compares a structurally connected trace without the required approval ancestors with a trace that includes them. Look for the failure and passing case separately. An intact chain and an adequately authorized chain are different questions.

These examples build data in memory and audit it. They do not send mail or run the actions described in their records.

### What the audit does not establish

- An absent record is missing **evidence** in the supplied trace, not proof nobody ever approved.
- A passing result means the supplied records satisfied the configured checks. It is not proof that the source records are truthful, capture every real-world effect, or cover every policy requirement.
- This is an audit of **recorded cause, approval and responsibility**, not a claim about a model's internal motives or what would happen under a real-world intervention. [W3C PROV-DM](https://www.w3.org/TR/prov-dm/) is a related general reference on provenance, not a CML compatibility claim.

## По-русски: что именно проверяем?

В обоих примерах почтовый сервис возвращает «отправлено». В первом журнале есть запись о разрешении на этот адрес и этот текст; во втором действие ссылается на запись, которой в журнале нет. Итог одинаковый, а доказательства разные.

Два вопроса для разбора: **существует ли запись, на которую ссылается действие?** И **покрывает ли это разрешение само действие?** Согласие на черновик не равно согласию на отправку. Если разрешение не видно в журнале, CML может указать на этот пробел, но не выводит из него, что согласия никогда не было.

Начните с двух команд выше: первая демонстрация показывает отсутствующую запись, вторая — разницу между просто связанной цепочкой и цепочкой с требуемыми разрешениями.
