# GraphQL Security Testing

GraphQL-specific assessment methodology: the failure modes that do not exist
in REST, and the ones REST testers misjudge when they arrive. The graph
structure changes where authorization is enforced and where it is forgotten,
and the methodology is organized around that shift.

## Recon

Introspection enabled: fine, take the schema. Disabled: try the alternatives,
because disabled introspection is a speed bump rather than a wall; field
suggestions in error messages enumerate the schema character by character,
GET-based introspection survives POST-only policies more often than it should,
and spec files in JS bundles hand over the graph to anyone who reads build
artifacts. Map the graph completely: queries, mutations, subscriptions, and
critically which types connect to money and identity, because that map decides
where the testing hours go. The recon output is an authorization matrix
skeleton per type, built before the first exploit attempt, because GraphQL
testing without a matrix degenerates into spot checks.

## The GraphQL-specific failure modes

Node ID enumeration: Relay-style global identifiers encoding type and ID in
base64, and the test is decode, increment, re-encode, which remains one of the
most reliable findings in the field. Field-level authorization gaps:
object-level authorization passes while sensitive fields leak, because the
object was checked but the fields were not, and the query asks for less than
the object returns; the test is wide queries against your own and a second
test identity, diffing what comes back. Batching abuse: operation-level rate
limits bypassed by aliasing one hundred operations into a single request,
which turns every rate limit in the application into a suggestion. Depth and
cost limits: where they exist, test the bypass; where they do not, the
nested-query DoS is a finding on its own. Mutation authorization is the
recurring headline: queries get tested, mutations get trusted, and mutation
IDOR is where the data changes hands. Subscriptions: authorization on
connection and per-message, since a subscription that authorizes once at
connect and streams forever afterward is a firehose with a bouncer at the
door.

## Testing workflow

Schema-first recon, then the authorization matrix per object type in both
horizontal and vertical dimensions, then batching and depth abuse, then
error-message analysis, then subscription checks. Every step is documented
with exact query and response pairs, because GraphQL errors leak internals
generously and the leaks are evidence: error messages that name resolvers,
expose validation internals, or distinguish existence from permission are
findings in themselves and lead to the next test. The workflow is ordered so
the cheap high-yield checks run first, because engagements are clocks and the
matrix is what keeps the hours honest.

## Reporting notes

GraphQL findings straddle categories: an IDOR that requires aliasing to
exploit at scale is also a rate-limit finding, and a field-leak is also an
authorization finding. Write the finding once with the full chain rather than
splitting it into three lows that individually look minor, because the split
is exactly how a real problem becomes three ignored tickets. The report
includes the schema excerpts that make each finding reproducible, and the
remediation section is structured per resolver layer, because GraphQL fixes
land in resolvers and field policies, not in a proxy rule.

## Scope and authorization

Testing runs against GraphQL endpoints you are authorized to assess, with
DoS-class tests (depth and aliasing volume) bounded by the engagement's change
windows and executed against staging where production load is a concern. Test
identities are the user pair the engagement designates, and no test mutates
another principal's data.
