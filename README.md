# GraphQL security testing: the attacker gets the map, so your per-resolver checks are the only wall

GraphQL hands the attacker a map of your backend and calls it a developer feature. Introspection, structured queries, alias batching, nested types -- every capability that makes the API pleasant to build with also makes it the most attacker-legible API surface in production today. My position after years of testing both REST and GraphQL estates: GraphQL vulnerabilities are rarely GraphQL-specific bugs; they are the same broken object-level authorization the industry has always had, concentrated into one endpoint where discovery costs a single query. This methodology is about exploiting that concentration systematically -- and about testing the three coupled layers (authorization, batching, cost) with the same tooling, because in GraphQL they break together.

## Introspection off is not introspection gone

Every serious deployment disables introspection in production, and every serious attacker gets the schema anyway. The routes: GraphiQL/Altair/playground endpoints left mounted with their own introspection at a sibling path; older clients that cache the schema; error messages that echo field suggestions (`Did you mean "email"?`) on malformed queries -- the suggestion oracle reconstructs types incrementally, and it survives introspection being off; and the schema of the same API from staging, mobile app bundles, or a previous API version. Tools built on suggestion-oracle enumeration and wordlist-driven field discovery are standard tradecraft precisely because the schema is a finite, guessable vocabulary:

```
# suggestion-oracle enumeration in practice
POST /graphql
{"query": "{ user { emailz } }"}
# -> "Cannot query field 'emailz' on type 'User'. Did you mean 'email' or 'emails'?"
```

The second-order meaning: the schema is not a secret, and defense plans that treat hiding it as a control are spending budget on the wrong problem. The correct question is: "if the adversary had the complete schema tonight, what would they try first?" That converts schema secrecy into a prioritization exercise -- every field that returns a user-owned object, every state-changing mutation, every resolver touching money -- and the honest answer almost always outranks the current patch queue.

## Field-level authorization is a per-resolver obligation and everyone delegates it

REST enforcement is a middleware problem -- one auth check per route, auditable at a glance. GraphQL enforcement is a *node* problem: every field on every type that resolves protected data must independently verify the caller's entitlement, because a query can reach any field through any path the type graph allows. `user { email }` may be guarded at the `user` resolver while `user { orders { shippingAddress } }` reaches the same data through an order edge that forgot its tenant filter. Batching with aliases turns one authenticated request into a thousand object fetches:

```
query {
  a1: user(id: 4417) { email }
  a2: user(id: 4418) { email }
  a3: user(id: 4419) { email }
  # ... xN: one HTTP request, N authorization decisions
}
```

If the rate limiter counts requests and the IDOR test takes one aliased query instead of a thousand HTTP round trips, the attacker's economics just improved by three orders of magnitude. The second-order meaning: the type graph is a new trust topology and nobody drew it on the whiteboard. The security model carried over from REST -- "the endpoint is guarded" -- is a category error in GraphQL, where the endpoint is one and the objects are many. The audit method that works is edge-driven: for every edge connecting an entity the caller owns to an entity someone else might own, attempt traversal with a foreign identifier -- inside lists, inside connections with pagination cursors, and inside mutation return values, which are notoriously under-guarded because teams assume mutations "just work" on the object the user passed in.

## Mutations are where authorization debt comes due

Mutation testing follows the state model, not the payload. Enumerate every mutation in the schema, classify by state change (ownership transfer, role change, payment, deletion, invitation), and for each: attempt it against an object the caller does not own; attempt it with forged or extra arguments (mass assignment lives here too -- mutation inputs frequently bind whole object updates); attempt it twice concurrently, because race conditions on coupon redemption, double-spend, and invite-limit bypass are routine; and attempt it with the operation reordered to violate preconditions -- withdraw before deposit settles, delete before download. The schema gives you the complete list of state transitions for free; use it. The second-order meaning: mutations are where a GraphQL finding stops being a data leak and becomes a business event. A read-side IDOR leaks PII; a write-side authorization gap on `transferFunds` or `redeemCoupon` moves value. Clients consistently under-test mutations because their tooling is read-oriented, and the discovery asymmetry favors the attacker precisely there.

## Batching, depth, and cost are availability controls with auth side effects

Query depth limits, alias caps, and cost analysis exist because a single query can express exponential work (`a { b { c { d ... } } }` nesting, cyclic type traversal) that naive resolver implementations execute eagerly. Deployments without these limits fall to trivial DoS; deployments with them sometimes mis-tune into an authorization side channel -- a "too expensive" rejection versus an executed query leaks whether the object exists, and per-alias error differentials in batched responses leak object-level outcomes one alias at a time. The second-order meaning: the availability and authorization layers are coupled through the query planner, and tuning one silently changes the other. A batched alias attack is simultaneously a rate-limit bypass, an IDOR accelerator, and a DoS vector, and the defense that fixes one dimension must be re-verified against the other two. Teams that bolt on a depth limit and move on have usually just documented their resolver count for the adversary. The production configuration that actually holds the three layers together is small enough to paste into a review:

```
# Apollo Server style cost control -- verify all three knobs exist
{ introspection: false,
  validationRules: [depthLimit(10), queryCostLimit({ max: 1000 })],
  persistedQueries: { allowArbitrary: false } }
# missing any one of the three leaves a layer open by default
```

| Layer | Attack primitive | What it measures | Coupled side effect |
|---|---|---|---|
| Introspection | schema pull / suggestion oracle | attacker's free recon | none -- pure asymmetry |
| Field authz | foreign-ID traversal per edge | per-resolver checks exist | error differentials leak existence |
| Batching | aliased N-in-1 query | rate limiter counts right thing | amplifies IDOR and DoS together |
| Cost/depth | nested cyclic query | query planner bounds | over-tuning creates existence oracle |
| Mutations | reordering + concurrency | state machine enforcement | race windows double-spend |

## Defender telemetry: what remains observable when the graph leaks

GraphQL concentrates logging opportunity the same way it concentrates attack surface -- one endpoint means one place to instrument. What I build on: per-resolver timing and access logs with the resolved object ID and the caller's identity, because the edge-traversal attack is invisible at the HTTP layer and loud at the resolver layer; authorization-failure counters per field -- a caller whose denial histogram suddenly spans new types is mapping the graph; query-complexity telemetry -- a persisted-query store plus a complexity ceiling converts the DoS class into a reject-log feed, and repeated rejects at the complexity ceiling are enumeration attempts; and error-message hygiene monitoring, because the suggestion oracle leaks through the same `errors` array your developers debug with -- suppress `Did you mean` in production and the attacker loses the incremental schema rebuild. The honey element: a decoy type in the schema (`internalAuditLog`, an object no legitimate client queries) -- any query touching it is signal with near-zero false positives, whether introspection is on or the attacker is guessing.

One field note, phrased honestly: on the estates where I found the worst GraphQL outcomes, introspection was off and the schema was still fully reconstructed -- via staging, mobile bundles, and the suggestion oracle -- in under a day. The teams who defended well were not the teams who hid the schema; they were the teams who could answer, per field, which resolver enforced the check, because that answer is the only one the type graph rewards.

GraphQL did not invent broken object-level authorization -- it just handed the attacker the entire schema and a batching engine to enumerate it, which means your per-resolver checks are the only thing between your data and one well-formed query.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
