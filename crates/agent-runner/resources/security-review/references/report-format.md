# Output contract details

Return one JSON object with summary, findings, open_questions and limitations.

Each finding includes rule_id, title, severity, confidence, evidence_level, path,
line, evidence, prerequisites, impact, remediation and regression_test.

- M0 evidence_level must be code_confirmed.
- Use high/medium confidence for formal candidates. Low-confidence speculation
  belongs in open_questions.
- Severity reflects impact/exploitability; confidence reflects evidence quality.
- Evidence cites concrete source-to-sink or missing-decision paths. Do not expose
  full secret values.
- Remediation identifies the structural control and owning layer.
- Regression_test describes an allowed control and rejected attack case.
- With no confirmed findings, summary says so only for the reviewed scope. Never
  claim that the code or repository is secure.
