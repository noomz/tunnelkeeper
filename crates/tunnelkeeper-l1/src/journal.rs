//! Reads the Daemon's state journal (private state dir) as the Platform
//! changes still applied: `apply` lines minus their `done` lines.

use std::collections::BTreeMap;
use std::path::Path;

use tunnelkeeper_platform::Applied;

pub fn live(state_dir: &Path) -> Vec<Applied> {
    let text = std::fs::read_to_string(state_dir.join("journal")).unwrap_or_default();
    let mut live = BTreeMap::new();
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).expect("journal line is JSON");
        if let (Some(id), Some(apply)) = (v["id"].as_u64(), v.get("apply")) {
            let a: Applied = serde_json::from_value(apply.clone()).expect("journal Applied");
            live.insert(id, a);
        } else if let Some(done) = v["done"].as_u64() {
            live.remove(&done);
        }
    }
    live.into_values().collect()
}
