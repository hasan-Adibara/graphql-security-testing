# GraphQL security testing: the attacker gets the map, so your per-resolver checks are the only wall

GraphQL hands the attacker a map of your backend and calls it a developer feature. Introspection, structured queries, alias batching, nested types -- every capability that makes the API pleasant also makes it the most attacker-legible surface in production. My position after years of testing both REST and GraphQL estates: GraphQL vulnerabilities are rarely GraphQL-specific bugs; they are the same broken object-level authorization the industry has always had, concentrated into one endpoint where discovery costs a single query. This methodology is about exploiting that concentration systematically -- and about testing the three coupled layers (authorization, batching, cost) with the same tooling, because in GraphQL they break together.

## Introspection off is not introspection gone

Every serious deployment disables introspection in production, and every serious attacker gets the schema anyway. The routes: GraphiQL/Altair/playground endpoints left mounted with their own introspection at a sibling path; older clients that cache the schema; error messages that echo field suggestions (`Did you mean "email"?`) on malformed queries -- the suggestion oracle reconstructs types incrementally, and it survives introspection being off; and the schema of the same API from staging, mobile app bundles, or a previous API version. Tools built on suggestion-oracle enumeration and wordlist-driven field discovery are standard tradecraft precisely because the schema is a finite, guessable vocabulary:

```
# suggestion-oracle enumeration in practice
POST /graphql
{"query": "{ user { emailz } }"}
# -> "Cannot query field 'emailz' on type 'User'. Did you mean 'email' or 'emails'?"
```

The consequence: the schema is not a secret, and defense plans that treat hiding it as a control are spending budget on the wrong problem. The correct question is: "if the adversary had the complete schema tonight, what would they try first?" That converts schema secrecy into a prioritization exercise, and the honest answer almost always outranks the current patch queue.

## Traversal debt

The model that organizes the authorization work is what I call traversal debt: in a type graph, the number of authorization decisions the application owes is not the number of endpoints -- it is the number of edges, and every edge added to the schema takes on debt whether or not anyone wrote a check for it. A GraphQL query traverses edges, and authorization must hold at every hop, not at the entry point: `user { orders { shippingAddress } }` is two decisions -- may this caller see this user, and may this caller see this order -- and a deployment that guarded only the first hop has traversal debt on the second, collectable by anyone who can spell the query. The debt compounds structurally: adding one edge from an existing type multiplies reachable paths, because every path that reached the parent type now extends through the new edge. That is why GraphQL estates grow more vulnerable as they grow more useful -- the feature work and the debt are the same commits. The model converts into an audit method: enumerate the type graph's edges from the schema, mark each edge with the entitlement it should enforce (owner-only, tenant-scoped, role-gated, public), and test the marked edges with foreign identifiers -- inside lists, inside connection pages reached through pagination cursors, and inside mutation return values, which carry the most debt. On a mid-sized schema of 40 types, the edge count typically lands between 100 and 200, and I have never audited one where every edge had a named enforcement point. The honest remediation is not fixing edges one by one; it is the per-resolver convention -- a data-loader layer that scopes every fetch by tenant before resolution -- because the debt is architectural, and one-by-one edge fixes are interest payments on a loan nobody refinanced.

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

If the rate limiter counts requests and the IDOR test takes one aliased query instead of a thousand HTTP round trips, the attacker's economics just improved by three orders of magnitude. The deeper problem: the type graph is a new trust topology and nobody drew it on the whiteboard. The security model carried over from REST -- "the endpoint is guarded" -- is a category error in GraphQL, where the endpoint is one and the objects are many.

## Mutations are where authorization debt comes due

Mutation testing follows the state model, not the payload. Enumerate every mutation in the schema, classify by state change (ownership transfer, role change, payment, deletion, invitation), and for each: attempt it against an object the caller does not own; attempt it with forged or extra arguments (mass assignment lives here too -- mutation inputs frequently bind whole object updates); attempt it twice concurrently, because race conditions on coupon redemption, double-spend, and invite-limit bypass are routine; and attempt it with the operation reordered to violate preconditions -- withdraw before deposit settles, delete before download. The schema gives you the complete list of state transitions for free; use it. In practice: mutations are where a GraphQL finding stops being a data leak and becomes a business event. A read-side IDOR leaks PII; a write-side authorization gap on `transferFunds` or `redeemCoupon` moves value. Clients consistently under-test mutations because their tooling is read-oriented, and the discovery asymmetry favors the attacker precisely there.

## Quantitative reality: alias counts, depth budgets, and batch economics

The numbers here are the difference between a theoretical and a practical attack. Aliasing: a single HTTP request carries no protocol-mandated alias cap -- 1,000 aliases in one POST body of roughly 60 KB is ordinary, so a rate limiter set at 100 requests per minute admits 100,000 object fetches per minute against an unprotected graph, while the equivalent REST enumeration at 100 requests per minute covers 100 objects. Three orders of magnitude, from one grammar feature. Depth: a depth limit of 10 on a schema with average branching factor 3 bounds naive enumeration, but the attacker does not need depth -- width via aliases and breadth via connection pagination (`first: 100`, cursor walking) both operate at depth 2-3, which is why depth limits stop the naive DoS query and nothing else.

## The operator decision path on a GraphQL endpoint

The forks come early and the wrong turns are expensive in credibility. Fork one: test endpoint auth first or pull the schema first? The tempting option is the auth check -- POST a query with no token, confirm 401, done. Wrong turn as an opener: the right order is schema acquisition first (introspection if it answers, suggestion oracle and staging bundles if not), auth matrix second, traversal last. Fork two: schema is closed and the oracle is slow -- brute-force the field vocabulary or move to mutations? The tempting option is to grind the oracle, because recon feels prerequisite. Wrong turn: the suggestion oracle reconstructs a schema in hours to days, while the mutation list is often recoverable in minutes from the mobile app bundle or a cached persisted-query manifest, and mutations carry the business-impact findings. Fork three: alias batching works -- how wide do you go? The tempting option is to prove the rate-limit bypass with a 5,000-alias query. Wrong turn on production: a wide batch is simultaneously the DoS vector, and proving the amplification at 5,000 aliases against a live backend is attacking the availability of a system whose data-authorization failure you have already proven at 50. The unifying rule: GraphQL hands the tester so much capability that restraint becomes a discipline of its own, and every fork above is won by choosing the smallest demonstration that settles the question.

## Batching, depth, and cost are availability controls with auth side effects

Query depth limits, alias caps, and cost analysis exist because a single query can express exponential work (`a { b { c { d ... } } }` nesting, cyclic type traversal) that naive resolver implementations execute eagerly. Deployments without these limits fall to trivial DoS; deployments with them sometimes mis-tune into an authorization side channel -- a "too expensive" rejection versus an executed query leaks whether the object exists, and per-alias error differentials in batched responses leak object-level outcomes one alias at a time. A batched alias attack is simultaneously a rate-limit bypass, an IDOR accelerator, and a DoS vector, and the defense that fixes one dimension must be re-verified against the other two. Teams that bolt on a depth limit and move on have usually just documented their resolver count for the adversary. The production configuration that actually holds the three layers together is small enough to paste into a review:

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

## Cost accounting: what GraphQL testing spends

GraphQL testing's noise ledger is dominated by one fact: everything happens on one endpoint, so the defender's per-request visibility is coarse and the attacker's volume is cheap to hide in baseline traffic. Schema acquisition via suggestion oracle is quiet in volume -- malformed queries at human pace, though distinctive in shape to anyone logging error ratios. The auth matrix and traversal testing are indistinguishable from application traffic: ordinary queries, some with foreign IDs, at ordinary rates. The loud tiers are the batch demonstrations (a 1,000-alias query is a latency spike on any backend and a memory allocation event on naive resolvers) and the concurrency races (20-50 simultaneous mutations are a real state-change event on the business objects involved). The single loudest step available is the unbounded cyclic nesting query -- the DoS proof -- which can take a backend down and should never run against production; it belongs in staging or behind the client's own load test window. The professional cost discipline for this surface: cap every batched query at the smallest decisive width, run races against test-owned objects only, and reconcile every state change the mutations produced.

## Failure modes and how they announce themselves

Failure one: introspection returns a permission error, and the tester concludes the schema is unobtainable. The suggestion oracle, the playground sibling path, the mobile bundle, and persisted-query manifests usually disagree. Right recovery: enumerate the schema side channels in order of cost -- mobile bundle parse (minutes), persisted-query hash probing (an APQ endpoint answers valid hashes with executed queries, and a hash list from the app bundle is a complete operation inventory), then the oracle for gaps. Failure two: the alias batch returns a single validation error ("aliases exceed maximum") -- a control the tester should log as found, not bypass. The wrong recovery is splitting the batch under the cap to "test anyway," which is real load generation; the right one is recording the cap, verifying it applies before cost accounting, and testing the cap's value at the boundary only. Failure three: the edge traversal returns null for a foreign object and the tester logs "protected." Null is ambiguous in GraphQL -- it can mean a guarded resolver, a filtered list, or a resolver that threw and the error was swallowed by `non-null` handling. Right recovery: request the sibling fields and the `errors` array in the same query -- an error entry with a different message for existing versus nonexistent IDs is the existence oracle, and the null that hides an error entry is a leak, not a wall. Failure four, the one that shapes engagements: the client's gateway enforces persisted queries only, arbitrary queries rejected -- and the tester concludes the surface is closed. The persisted-query store is itself the surface: if the store accepts registration from any authenticated client, the attacker registers their own operation and the arbitrary-query class returns by the front door. Every one of these failures is a closed door mistaken for a wall, and the recovery habit is the same each time -- find the next door before declaring the wall.

## Defender telemetry: what remains observable when the graph leaks

GraphQL concentrates logging opportunity the same way it concentrates attack surface -- one endpoint means one place to instrument. What I build on: per-resolver timing and access logs with the resolved object ID and the caller's identity, because the edge-traversal attack is invisible at the HTTP layer and loud at the resolver layer; authorization-failure counters per field -- a caller whose denial histogram suddenly spans new types is mapping the graph; query-complexity telemetry -- a persisted-query store plus a complexity ceiling converts the DoS class into a reject-log feed, and repeated rejects at the complexity ceiling are enumeration attempts; and error-message hygiene monitoring, because the suggestion oracle leaks through the same `errors` array your developers debug with -- suppress `Did you mean` in production and the attacker loses the incremental schema rebuild. The honey element: a decoy type in the schema (`internalAuditLog`, an object no legitimate client queries) -- any query touching it is signal with near-zero false positives.

One observation, phrased honestly: on the estates where I found the worst GraphQL outcomes, introspection was off and the schema was still fully reconstructed -- via staging, mobile bundles, and the suggestion oracle -- in under a day. The teams who defended well were not the teams who hid the schema; they were the teams who could answer, per field, which resolver enforced the check, because that answer is the only one the type graph rewards.

GraphQL did not invent broken object-level authorization -- it just handed the attacker the entire schema and a batching engine to enumerate it, which means your per-resolver checks are the only thing between your data and one well-formed query.

## The dialectic: the strongest GraphQL defense, and what beat it

The strongest version of this defense is the modern gateway stack, done completely: introspection off, persisted queries only (APQ, closed registration), per-resolver authorization via a directive-based policy layer, alias caps, per-operation cost budgets, error sanitization (no `Did you mean`), field-level telemetry. Stated at its best, this design closes nearly every class here at once: no arbitrary queries means no novel traversal, alias caps kill batching economics, sanitized errors kill the oracle. The classic playbook has bounced on every estate I tested that ran the full stack. The bypass evolution was patience, not cleverer GraphQL: old operations stay valid as the schema grows, and each new edge ships pre-authorized inside its own new persisted operation. Second bypass: mutation-level business logic, which no gateway control measures -- cost and authz are bounded per field, but withdraw-before-settle ordering lives in the resolver, and the gateway forwards it faithfully. Where the defense holds: reconnaissance denial and availability. Where it does not: authorization and business invariants -- properties of resolvers, and a gateway is not a resolver. The stack raises the attacker's price from a query to a source diff -- worth having, provided nobody concludes it solved authz.

## End-to-end trace: one persisted operation, four hops of debt

Follow one artifact: operation hash `sha256:9f2c...`, registered by the mobile team in sprint 34 -- `query OrderDetail($id: ID!) { order(id: $id) { total shippingAddress { line1 } } }`. Hop 1: the app registers the operation; the gateway stores it; no authz review happens, because registration is a developer workflow. Transition: code to persisted store. Hop 2: sprint 40 adds `order.shippingAddress` as a convenience edge; the persisted operation is unchanged, so the schema change triggers no review either. Transition: schema growth to silent capability growth. Hop 3: attacker pulls the mobile bundle, diffs the operation manifest, extracts the hash, and POSTs it with `{"id": "4418"}` -- a foreign ID. The gateway validates the hash and executes; the order resolver (guarded) passes while the shippingAddress edge (unguarded) resolves another tenant's address. Transition: authorized operation to unauthorized traversal. Hop 4: tenant B's address lands in tenant A's session. Every hop used a feature the defense shipped on purpose; the failure was the missing review at hop 2 -- which is why operation allow-lists decay into edge debt unless review fires on schema diffs too.

## Actor tiers on the same graph

Script kiddie: points a public scanner at the endpoint, runs the default introspection and alias-batch checks, gets blocked, posts the 403s online. Defenders see malformed-query noise -- the tier the gateway stack was built to embarrass. Organized intrusion set: walks the mobile bundle's manifest diff first, probes valid persisted operations with foreign IDs at human pace, stays under the cost ceiling; the only unusual telemetry is a denial histogram spreading across new types. Advanced/resourced actor: touches the production graph only after the changelog shows a new edge, then fires one persisted operation with a foreign ID -- the lowest-signal request in the estate's history, usually the one that works. What each tier predicts: scanner noise, then plausible traffic with a drifting denial histogram, then one request. The middle tier's drift is the reliable detection -- field-level denial counters matter more than any WAF rule here.

## Detection engineering: denial histogram drift

```
DeviceDiscovery
| where TimeGenerated > ago(1h)
| extend field = tostring(parse_json(Properties).field), caller = tostring(parse_json(Properties).caller)
| summarize denials=dcount(field) by caller
| where denials > 5
```

Rendered against a resolver-level authz log that records every authorization failure with the field and caller identity. False-positive budget: legitimate clients hit authorization walls during rollouts -- a new UI querying fields a role never had. I budget one triaged cluster per release; the alternative (thresholds that silence rollouts) also silences the mapping attack that precedes the worst findings. The dcount shape is the point: enumeration is a spread across types, not volume -- eight untouched types in an hour is signal at any traffic level.

## What I would hunt next

Three adjacent surfaces this topic implies that I rarely see on scope. Subscriptions: websocket GraphQL carries its own authorization model, and every subscription field is an edge with the same traversal debt plus a persistent channel -- REST-era testing never covers it. Federation: the graph is composed across services, and ownership of per-edge authz dissolves at the boundary. And the APQ store: enumerate every registered operation, diff against the client bundles in production use, and treat the orphans -- registered but no longer shipped -- a dormant inventory any valid token can execute.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
