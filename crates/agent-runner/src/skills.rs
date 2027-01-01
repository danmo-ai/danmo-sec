use agent_core::{
    RunResolveContext, SkillDescriptor, SkillReadRequest, SkillResource, SkillSnapshot,
};
use async_trait::async_trait;
use danmo_agent::{AgentError, SkillProvider};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SECURITY_SKILL_ID: &str = "security-review";
pub const SECURITY_SKILL_VERSION: &str = "1.0.0";

const SKILL: &str = include_str!("../resources/security-review/SKILL.md");
const WORKFLOW: &str = include_str!("../resources/security-review/references/workflow.md");
const CHECKLIST: &str = include_str!("../resources/security-review/references/checklists.md");
const REPORT: &str = include_str!("../resources/security-review/references/report-format.md");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillManifest {
    pub id: String,
    pub version: String,
    pub hash: String,
}

pub fn skill_manifest() -> SkillManifest {
    SkillManifest {
        id: SECURITY_SKILL_ID.into(),
        version: SECURITY_SKILL_VERSION.into(),
        hash: content_hash(),
    }
}

fn content_hash() -> String {
    let mut hasher = Sha256::new();
    for (path, content) in [
        ("SKILL.md", SKILL),
        ("references/workflow.md", WORKFLOW),
        ("references/checklists.md", CHECKLIST),
        ("references/report-format.md", REPORT),
    ] {
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update(content.as_bytes());
        hasher.update([0]);
    }
    format!("{:x}", hasher.finalize())
}

fn snapshot() -> SkillSnapshot {
    SkillSnapshot {
        skills: vec![SkillDescriptor {
            id: SECURITY_SKILL_ID.into(),
            path: SECURITY_SKILL_ID.into(),
            name: "Security Review".into(),
            description: "Versioned evidence-first static application security review".into(),
            tool_ids: vec![],
        }],
        tool_bindings: vec![],
        spec_version: 1,
        spec_hash: content_hash(),
    }
}

#[derive(Debug)]
pub struct SecuritySkillProvider;

#[async_trait]
impl SkillProvider for SecuritySkillProvider {
    async fn resolve(&self, context: &RunResolveContext) -> Result<SkillSnapshot, AgentError> {
        if context
            .skill_grants
            .iter()
            .any(|id| id == SECURITY_SKILL_ID)
        {
            Ok(snapshot())
        } else {
            Ok(SkillSnapshot::default())
        }
    }

    async fn read(&self, request: SkillReadRequest) -> Result<SkillResource, AgentError> {
        if !request
            .scope
            .skill_grants
            .iter()
            .any(|id| id == SECURITY_SKILL_ID)
        {
            return Err(AgentError::Provider(
                "security-review is not granted".into(),
            ));
        }
        let content = match request.path.as_str() {
            SECURITY_SKILL_ID | "security-review/SKILL.md" => SKILL,
            "security-review/references/workflow.md" => WORKFLOW,
            "security-review/references/checklists.md" => CHECKLIST,
            "security-review/references/report-format.md" => REPORT,
            _ => {
                return Err(AgentError::Provider(format!(
                    "unknown security skill resource: {}",
                    request.path
                )));
            }
        };
        Ok(SkillResource {
            content: content.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn skill_is_versioned_readable_and_fail_closed() {
        let manifest = skill_manifest();
        assert_eq!(manifest.version, "1.0.0");
        assert_eq!(manifest.hash.len(), 64);
        let context = RunResolveContext {
            skill_grants: vec![SECURITY_SKILL_ID.into()],
            ..Default::default()
        };
        let snapshot = SecuritySkillProvider.resolve(&context).await.unwrap();
        assert_eq!(snapshot.spec_hash, manifest.hash);
        let skill = SecuritySkillProvider
            .read(SkillReadRequest {
                scope: context.clone(),
                path: "security-review/references/workflow.md".into(),
            })
            .await
            .unwrap();
        assert!(skill.content.contains("trust boundaries"));
        assert!(SecuritySkillProvider
            .read(SkillReadRequest {
                scope: context.clone(),
                path: "../other".into(),
            })
            .await
            .is_err());
        assert!(SecuritySkillProvider
            .read(SkillReadRequest {
                scope: RunResolveContext::default(),
                path: SECURITY_SKILL_ID.into(),
            })
            .await
            .is_err());
    }
}
