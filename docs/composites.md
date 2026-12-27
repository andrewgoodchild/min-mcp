# Composites — a multi-step chain as one tool

A `workflows:` entry exposes a **fixed sequence of upstream calls as a single
composite tool** — the linear subset of the
[Arazzo](https://spec.openapis.org/arazzo/latest.html) workflow spec (no
branching, no success-criteria DSL), which covers most of the chains agents
actually run. The agent sees one tool and calls it once; min-mcp runs the steps
internally, threading each step's output into the next.

Measured: exposing one composite cut a 3-step Stripe task **6.8× on tokens** (and
collapsed the token variance ~40×) at equal success.

## Anatomy

```yaml
workflows:
  - id: createCheckoutForNewProduct        # what the agent calls
    description: "Create a product, a one-time price, and a checkout session in one call."
    inputs:                                # JSON Schema of the composite's inputs
      type: object
      required: [name, amount]
      properties:
        name:   { type: string }
        amount: { type: integer, description: price in cents }
    steps:
      - id: product
        tool: stripe.PostProducts
        input: { body: { name: "$inputs.name" } }
        output: { id: id }                 # keep response `id` as steps.product.id
      - id: price
        tool: stripe.PostPrices
        input:
          body:
            product: "$steps.product.id"   # thread the previous step's output
            unit_amount: "$inputs.amount"
            currency: usd                  # constants are hardcoded
        output: { id: id }
      - id: session
        tool: stripe.PostCheckoutSessions
        input:
          body:
            mode: payment
            line_items: [ { price: "$steps.price.id", quantity: 1 } ]
        output: { url: url }
    outputs:                               # what the composite returns
      url: "$steps.session.url"
```

## Runtime expressions

String values in a step `input` (and in `outputs`) may reference:

- `$inputs.<path>` — a field of the composite's own inputs. An **omitted** input
  resolves to `null` and is dropped (not sent as a literal), so optional inputs
  just disappear.
- `$steps.<stepId>.<name>` — a value a prior step extracted via its `output` map.
  A missing step output keeps its literal, so an authoring bug is visible rather
  than silently null.

`output: { name: "dotted.path" }` extracts fields from a step's response body
(e.g. `{ id: id }` keeps `body.id` as `$steps.<id>.id`).

**`inputs` is enforced before the first step.** A call that is missing a
`required` input, or gives one a value outside its `enum`, is refused with a
`PREFLIGHT_ERROR` naming the field, and nothing has run. Declare everything the
later steps need: an undeclared one is only found missing when its step is
reached, after earlier steps have written. `fields` narrows a composite's outputs
like any other result.

## Retries

A step may ask to be called again when no answer came (a timeout, a dropped
connection, a 5xx):

```yaml
      - id: balance
        tool: stripe.GetBalance
        retries: 2                         # 0 by default, at most 5
```

Only a tool its upstream marks read-only is ever called again. On any other,
`retries` does nothing and min-mcp warns at startup: a write that was not
answered may have happened. An error the upstream did answer with is not retried.
The first retry waits a quarter of a second, and each one after it twice as
long. Each is a call like any other to rate limits, the authorizer and the log.

## Authoring guidance

Decide, for each step argument, whether it is:

- **constant** — the same every time → hardcode it in the step (`currency: usd`);
- **threaded** — comes from a prior step's output → `$steps.<id>.<field>`;
- **free** — varies per call → expose it as a composite `input` and reference
  `$inputs.x`.

Keeping the exposed inputs to just the *free* bits is what makes the composite
easy for the agent to call correctly.

## Safety: a composite is not a transaction

That a run always ends, keeps to the order, stops at a failure, sends no write
twice, and says "safe to re-run" only when it is, is
[proved](../proofs/README.md#composites).

On a step failure the composite **aborts fail-fast**; remaining steps are
skipped. But steps that already ran are **not rolled back** — there is no
compensation/saga logic and no idempotency keys. So the failure says what
already happened, because the natural recovery — re-run the composite — repeats
every write that committed:

```text
WORKFLOW_FAILED: {
  "workflow": "stripe.checkout",
  "fix": "Step(s) [\"product\"] already took effect upstream and are NOT rolled back. Do not re-run this workflow — …",
  "failed_step": {"step": "price", "tool": "stripe.PostPrices", "outcome": "failed", "error": "…"},
  "completed": [{"step": "product", "tool": "stripe.PostProducts", "effect": "write", "outputs": {"id": "prod_123"}}],
  "not_run": [{"step": "session", "tool": "stripe.PostCheckoutSessions"}]
}
```

- `completed` lists each step that succeeded, with its extracted `outputs`, so
  the agent can finish the chain by hand without recreating what exists.
  `effect` is `read` only when the upstream marks the tool read-only (a spec
  `GET`, or `readOnlyHint`); anything else is assumed to write.
- `failed_step.outcome` is `not_run` (refused locally — rate limit, preflight,
  breaker — so nothing was sent), `failed` (the upstream answered with an
  error), or `unknown` (sent, no answer or a 5xx, so it
  may have taken effect; or held back, under
  [`lost_write_hold_s`](configuration.md), because the same write was sent before and
  not answered).
- `fix` says a re-run is safe only when no earlier step wrote and the failed
  step is not an unanswered write.

The hazard is entirely about *writes that already committed*, and it is
strictly a multi-write problem:

| class | definition | safe? |
|---|---|---|
| **read-only** | no writes | ✅ nothing to strand |
| **single-terminal-write** | one write, and it is the last step | ✅ a failure means the write never happened |
| **mid-chain-write** | one write, not last | ⚠️ reorder the write last, or use idempotency keys |
| **multi-write** | ≥2 writes | ⚠️ partial completion strands orphans — needs idempotency keys / verification |

The residual edge even a single-terminal-write can't dodge is the universal
**lost-response** case (write commits, response lost in transit → a retry
duplicates); only idempotency keys close that, and it's a property of the
underlying API, not of composites.

This hazard is **composite-only**: an [overlay](overlays.md) is a single-call
transform, so it never issues a second write and is always trivially write-safe.
Composition — issuing call #2 — is what introduces transactionality at all.

For write-chains (like the checkout composite above, which has three writes),
verify the composite against the live API before trusting it. See
[`examples/stripe-composite.yaml`](../examples/stripe-composite.yaml).

## What's not built

Full Arazzo (branching, `successCriteria`, retrying writes, nested workflows), rollback /
compensation, and idempotency-key threading are deliberately out of scope for the
linear subset. A prior experiment in *auto-discovering* composites from agent
traces was investigated and cut.
