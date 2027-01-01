use std::path::{Path, PathBuf};

use danmo_sec_agent::{DanmoSecurityAgent, ModelConfig, ReviewRequest, SecurityReviewer};
use danmo_sec_domain::{Confidence, EvidenceLevel};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EvalCase {
    id: String,
    path: String,
    expect_finding: bool,
    #[serde(default)]
    expected_rule: Option<String>,
    goal: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CaseResult {
    id: String,
    passed: bool,
    expected_finding: bool,
    confirmed_candidates: usize,
    matched_expected_rule: bool,
    steps_used: usize,
    open_questions: usize,
    limitations: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("SEC_EVAL_ACK").ok().as_deref() != Some("authorized-local-fixtures") {
        return Err(
            "set SEC_EVAL_ACK=authorized-local-fixtures to run only the bundled local fixtures"
                .into(),
        );
    }
    let base_url = required("SEC_EVAL_MODEL_BASE_URL")?;
    let model_id = required("SEC_EVAL_MODEL_ID")?;
    required("SEC_EVAL_API_KEY")?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();
    let evals = root.join("evals");
    let cases: Vec<EvalCase> =
        serde_json::from_str(&std::fs::read_to_string(evals.join("cases.json"))?)?;
    let output_dir = root.join("out/evals");
    std::fs::create_dir_all(&output_dir)?;
    let runner = DanmoSecurityAgent::new(
        &output_dir,
        ModelConfig {
            provider_id: "evaluation".into(),
            model_id,
            base_url,
            api_key_env: "SEC_EVAL_API_KEY".into(),
            context_window: 128_000,
            max_output_tokens: 8_192,
        },
    )?;
    let mut results = Vec::new();
    for case in cases {
        let outcome = runner
            .review(ReviewRequest {
                scan_id: format!("eval-{}", case.id),
                project_id: "real-model-evaluation".into(),
                repository_root: evals.join(&case.path),
                repository_revision: "bundled-fixture-v1".into(),
                goal: case.goal.clone(),
                cancellation: tokio_util::sync::CancellationToken::new(),
            })
            .await?;
        let candidates: Vec<_> = outcome
            .candidates
            .iter()
            .filter(|candidate| {
                candidate.confidence != Confidence::Low
                    && candidate.evidence_level == EvidenceLevel::CodeConfirmed
            })
            .collect();
        let matched = case.expected_rule.as_ref().is_some_and(|rule| {
            candidates
                .iter()
                .any(|candidate| candidate.rule_id.eq_ignore_ascii_case(rule))
        });
        let passed = if case.expect_finding {
            !candidates.is_empty() && matched
        } else {
            candidates.is_empty()
        };
        results.push(CaseResult {
            id: case.id,
            passed,
            expected_finding: case.expect_finding,
            confirmed_candidates: candidates.len(),
            matched_expected_rule: matched,
            steps_used: outcome.steps_used,
            open_questions: outcome.open_questions.len(),
            limitations: outcome.limitations,
        });
    }
    let passed = results.iter().filter(|result| result.passed).count();
    let case_count = results.len();
    let report = serde_json::json!({
        "schemaVersion": 1,
        "caseCount": case_count,
        "passed": passed,
        "failed": results.len() - passed,
        "results": results,
        "note": "Small bundled smoke evaluation, not a statistically significant detection benchmark."
    });
    let text = serde_json::to_string_pretty(&report)?;
    std::fs::write(output_dir.join("real-model-report.json"), &text)?;
    println!("{text}");
    if passed != case_count {
        return Err("one or more real-model evaluation cases failed".into());
    }
    Ok(())
}

fn required(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("{name} is required for explicit real-model evaluation").into())
}
