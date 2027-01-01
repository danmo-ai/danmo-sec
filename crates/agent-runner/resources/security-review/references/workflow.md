# Review workflow

1. Identify the requested goal, repository revision and intended business behavior.
2. Map entry points, identities, tenants, roles, sensitive assets and trust boundaries.
3. Start with security-relevant entry points and changed/high-risk modules; do not
   claim whole-repository coverage when only selected files were read.
4. For each candidate, trace forward from attacker-controlled source to a sensitive
   sink or decision, and backward to every relevant caller.
5. Read helper implementations, middleware and framework configuration. A dangerous
   API alone is not a vulnerability; an upstream check must be proven to cover this path.
6. Check alternate paths such as bulk/export/job/RPC handlers for missing controls.
7. Merge symptoms sharing one root cause. Put unresolved business/runtime ambiguity
   in open_questions and material coverage gaps in limitations.

No tests, scanners or exploits are executed in M0. Recommendations for regression
tests are part of the output, not evidence that tests ran.
