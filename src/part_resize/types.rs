//! Shared plan structure reported by offline partition resizer engines.

/// Summary of an offline filesystem resize plan or completed resize operation.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct ResizePlan {
    pub filesystem: &'static str,
    pub direction: &'static str, // "shrink" | "grow" | "noop"
    pub current_bytes: u64,
    pub target_bytes: u64,
    pub min_bytes: u64,
    pub max_bytes: Option<u64>,
    pub unit_bytes: u64,
    pub relocated_units: u64,
    pub relocated_inodes: u64,
    pub affected_files: Vec<String>,
    pub warnings: Vec<String>,
}
