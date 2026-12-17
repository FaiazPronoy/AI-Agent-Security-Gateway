# Policy reference

A policy is one YAML file. Unknown keys are errors, so a typo cannot silently weaken a rule. Validate with `agentgw policy check policy.yaml`.

```yaml
version: 1
mode: enforce            # or dry_run: decide and audit, but never block
defaults:
  on_untrusted_session: approval   # or deny
  resource_label: untrusted:resource
  prompt_label: untrusted:prompt
  accept_user_input: false         # true lets the host send agentgw/userInput
classification:
  invoice.read:    { output: ["untrusted:document"] }
  supplier.lookup: { output: ["trusted:supplier_registry"] }
  crm.get:         { output: ["trusted:crm"], sensitive_fields: [nid] }
  payment.create:  { sink: internal, impact: high }
  email.send:      { sink: external, impact: high }
agents:
  finance-agent:
    resources: deny       # resources/read
    prompts: deny         # prompts/get
    tools:
      invoice.read: allow
      admin.*: deny
      payment.create:
        decision: approval
        rate_limit:  { max: 20, per_seconds: 3600 }
        spend_limit: { field: amount, max: 200000, per_seconds: 86400 }
        time_window: { days: [sun, mon, tue, wed, thu], start: "09:00", end: "17:00", utc_offset: "+06:00" }
        constraints:
          amount: { max: 50000, min: 1, currency: BDT }
          supplier_id: { must_come_from: ["trusted:supplier_registry"] }
          supplier_account:
            must_come_from: ["trusted:supplier_registry"]
            same_record_as: [supplier_id]
      email.send:
        constraints:
          to: { domains: ["example.test"], on_fail: approval }
          body: { optional: true }
    sessions:
      "review-*":
        tools:
          payment.create: deny
```

## Matching

- Anything with no matching rule is denied.
- A `deny` rule matching by any pattern wins.
- Otherwise the exact name wins, then the longest wildcard pattern.
- Session rules can only make a decision stricter.

## Classification

| Key | Meaning |
|---|---|
| `output` | Labels for values in this tool's output. Labels starting with `trusted:` are trusted. The default is `untrusted:unclassified` |
| `sensitive` | Every value in the output is sensitive |
| `sensitive_fields` | Only these JSON keys are sensitive |
| `sink` | `none`, `internal` or `external`. Sensitive data can never reach an `external` sink |
| `impact` | `low`, `medium` or `high`. High-impact tools need approval after untrusted exposure. Audit failure blocks anything above `low` |

## Constraints

| Key | Check |
|---|---|
| `max`, `min` | Numeric range. Grouped and Bangla digits are understood. Anything unparseable is denied |
| `currency` | The sibling argument named by `currency_field` (default `currency`) must equal this |
| `enum` | One of the listed values |
| `pattern` | Full regular-expression match |
| `path_prefixes` | Normalized path inside a prefix. Encoded `..` and NUL bytes are denied |
| `domains` | URL or email host equals a domain or is a subdomain of it. Credentials in URLs are denied |
| `must_come_from` | Provenance labels the value must have been seen with. Unknown provenance is denied |
| `same_record_as` | The value and the listed arguments appeared in one trusted record |
| `optional` | Allow the argument to be absent |
| `on_fail` | `deny` (default) or `approval`. With `approval`, a failed value check asks a person instead of refusing. It never softens another rule, and it does not apply to `must_come_from` or `same_record_as` |

With any constraint or `allowed_args`, arguments not listed are denied.

## User input from the host

With `accept_user_input: true`, the client host can send the user's own words before the agent acts:

```json
{"jsonrpc": "2.0", "id": 7, "method": "agentgw/userInput", "params": {"text": "Pay SUP-1001 to BD77-NEWB-4444-1212"}}
```

Identifiers, amounts, accounts, addresses and paths in the text then count as `trusted:user` in that session. A model cannot send this method, because it can only ask the host for tool calls. Turn it on only where the host program, not the model, decides what goes into it. The text is audited as a keyed fingerprint, never stored raw.

## Reloading

`agentgw proxy` checks the policy file about once a second. A valid edit applies to the next call and is audited as `policy_loaded`. An invalid edit is audited as `policy_rejected`, and the last good policy stays in force.

## Tests

```yaml
cases:
  - { name: read invoices, agent: finance-agent, tool: invoice.read, expect: allow }
  - { name: no shell, agent: finance-agent, tool: shell.run, expect: deny }
```

Run with `agentgw policy test policy.yaml cases.yaml`. The dashboard's dry-run view checks one call without running it or using limits.
