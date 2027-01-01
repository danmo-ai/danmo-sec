# Selective checks

Apply only checks relevant to the code. Do not emit a mechanical checklist.

- Authentication and authorization: object/function/tenant ownership, alternate
  read/write/export/job paths, fail-open errors, mass assignment and privilege changes.
- Injection: SQL/NoSQL, commands, templates, expressions, deserialization and dynamic
  loading. Check structural parameterization rather than incomplete escaping.
- Files and uploads: canonical containment, traversal, symlinks, archive entries,
  overwrite, content/type/size and ownership on read/write/delete/download.
- Network: SSRF through scheme/host/port/path/headers/redirects, internal services,
  credential forwarding and unbounded responses.
- Web/session: context-specific XSS, CSRF, origin checks, CORS, open redirects,
  cookies, token rotation and session fixation.
- Secrets/data/crypto: source, logs, errors, traces, URLs and responses; randomness,
  nonce/IV handling, certificate verification and key separation.
- Business/supply chain: workflow reordering, replay, races, amounts/quotas,
  dependencies, install hooks, CI privileges and unpinned remote execution.
