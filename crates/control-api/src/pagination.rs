use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{StoreError, StoreResult};

#[derive(Debug, Clone)]
pub struct Pagination {
    pub limit: usize,
    pub cursor: Option<Cursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub timestamp: DateTime<Utc>,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl Pagination {
    pub fn new(limit: Option<u32>, encoded: Option<&str>) -> StoreResult<Self> {
        let limit = limit.unwrap_or(50).clamp(1, 200) as usize;
        let cursor = encoded
            .map(|encoded| {
                let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|error| {
                    StoreError::InvalidInput(format!("invalid pagination cursor: {error}"))
                })?;
                serde_json::from_slice(&bytes).map_err(StoreError::from)
            })
            .transpose()?;
        Ok(Self { limit, cursor })
    }
}

impl Cursor {
    pub fn encode(&self) -> StoreResult<String> {
        Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&self)?))
    }
}

pub(crate) fn make_page<T>(
    mut items: Vec<T>,
    pagination: &Pagination,
    key: impl Fn(&T) -> (DateTime<Utc>, String),
) -> StoreResult<Page<T>> {
    let has_more = items.len() > pagination.limit;
    if has_more {
        items.truncate(pagination.limit);
    }
    let next_cursor = if has_more {
        let (timestamp, id) = key(items.last().expect("nonempty page"));
        Some(Cursor { timestamp, id }.encode()?)
    } else {
        None
    };
    Ok(Page { items, next_cursor })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip_and_limits_are_stable() {
        let cursor = Cursor {
            timestamp: DateTime::parse_from_rfc3339("2026-12-31T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            id: "prj-1".into(),
        };
        let pagination = Pagination::new(Some(1), Some(&cursor.encode().unwrap())).unwrap();
        assert_eq!(pagination.limit, 1);
        assert_eq!(pagination.cursor, Some(cursor));
        assert!(Pagination::new(None, Some("not-a-cursor")).is_err());
        assert_eq!(Pagination::new(Some(10_000), None).unwrap().limit, 200);
    }
}
