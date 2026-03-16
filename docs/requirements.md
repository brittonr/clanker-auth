# Capability Token Framework Requirements

Generic token infrastructure invariants that hold for any `Cap` implementation.
These complement the domain-specific capability proofs in downstream consumers
(e.g., clankers' pattern matching and file access proofs).

## Builder

r[auth.build.no-escalation]
During delegation, the builder MUST reject any child capability that is not
contained by at least one parent capability. This prevents privilege escalation
through the delegation chain.

r[auth.build.depth-bound]
The builder MUST reject delegation when the resulting depth would exceed
`MAX_DELEGATION_DEPTH`. This bounds the proof chain length.

r[auth.build.delegate-required]
The builder MUST reject delegation when the parent token does not contain
at least one capability where `is_delegate()` returns true.

## Verifier

r[auth.verify.revocation]
The verifier MUST reject tokens whose hash appears in the revocation set.

r[auth.verify.audience]
The verifier MUST reject tokens with a specific audience key when the
presenter's key does not match, and MUST reject when no presenter is
provided for a key-bound token.

r[auth.verify.chain-complete]
When verifying a delegated token with trusted roots configured, the verifier
MUST walk the full proof chain from leaf to a trusted root. Verification
fails if any link is missing or if the chain does not terminate at a
trusted root.

## Credential

r[auth.credential.self-contained]
The Credential type MUST bundle the full delegation proof chain so that
verification requires only the credential contents and trusted root keys —
no parent cache or network calls.

## Composition

r[auth.delegation.transitivity]
If capability containment is transitive and the builder enforces containment
at each delegation level, then no token in the chain can authorize operations
that the root token does not authorize.
