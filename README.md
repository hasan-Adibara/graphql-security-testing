# GraphQL Security Testing

GraphQL-specific assessment methodology â€” the failure modes that don't exist in REST and the ones REST testers misjudge.

## Recon
- Introspection enabled? Fine â€” take the schema. Disabled? Try the alternatives: field suggestions (error-based discovery), GET-based introspection, spec files in JS bundles
- Map the graph: queries, mutations, subscriptions, and â€” critically â€” which types connect to money/identity

## The GraphQL-specific failure modes
1. **Node ID enumeration**: Relay-style global IDs (base64(type:id)) â€” decode, increment, re-encode
2. **Field-level authz gaps**: object-level authz passes, sensitive fields leak (the query asks for less than the object returns)
3. **Batching abuse**: operation-level rate limits bypassed by aliasing 100 operations into one request
4. **Depth/cost bypass**: complexity limits where they exist; no limits where they don't
5. **Mutation authz**: queries tested, mutations trusted â€” mutation IDOR is the recurring finding
6. **Subscriptions**: authz on subscription connect, and per-message authorization

## Testing workflow
Schema-first recon â†’ authz matrix per object type (horizontal AND vertical) â†’ batching/depth abuse â†’ error-message analysis â†’ subscription checks. Document with the exact query/response pairs â€” GraphQL errors leak internals generously.

## Reporting notes
GraphQL findings often straddle categories (IDOR + authz + rate limiting). Write the finding once with the full chain â€” don't split it into three lows that individually look minor.

