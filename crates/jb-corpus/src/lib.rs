use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use jb_model::{DivergenceEvent, TestCase};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Validates that an untrusted identifier is a single safe path component (no separators,
/// traversal segments, drive prefixes, NUL, or control characters).
pub fn validate_safe_path_segment(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 200
        || id == "."
        || id == ".."
        || id.contains(['/', '\\', ':', '\0'])
        || id.chars().any(|c| c.is_control())
    {
        return Err(anyhow!("unsafe path segment: {id:?}"));
    }
    let mut comps = Path::new(id).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(anyhow!("unsafe path segment: {id:?}")),
    }
}

pub fn load_corpus(dir: &Path) -> Result<Vec<TestCase>> {
    let mut cases = Vec::new();
    if !dir.exists() {
        return Ok(cases);
    }
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let case: TestCase = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing testcase {}", path.display()))?;
        cases.push(case);
    }
    cases.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(cases)
}

pub fn write_divergence_event(
    base_dir: &Path,
    event: &DivergenceEvent,
    case: &TestCase,
) -> Result<PathBuf> {
    validate_safe_path_segment(&event.testcase_id)?;
    let day = Utc::now().format("%Y-%m-%d").to_string();
    let out_dir = base_dir.join(day);
    fs::create_dir_all(&out_dir).with_context(|| format!("creating {}", out_dir.display()))?;

    let event_path = out_dir.join(format!("{}-event.json", event.testcase_id));
    let case_path = out_dir.join(format!("{}-testcase.json", event.testcase_id));

    let mut stable_event = event.clone();
    stable_event.artifacts = vec![case_path.clone()];

    fs::write(&event_path, serde_json::to_vec_pretty(&stable_event)?)
        .with_context(|| format!("writing {}", event_path.display()))?;
    fs::write(&case_path, serde_json::to_vec_pretty(case)?)
        .with_context(|| format!("writing {}", case_path.display()))?;
    Ok(event_path)
}

#[cfg(test)]
mod tests {
    use super::{load_corpus, write_divergence_event};
    use chrono::Utc;
    use jb_model::{DivergenceEvent, ExecResult, OutPoint, TestCase, Utxo};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn sample_case() -> TestCase {
        TestCase {
            id: "tc-001".to_string(),
            description: "roundtrip".to_string(),
            network: "regtest".to_string(),
            utxo_set: vec![Utxo {
                outpoint: OutPoint {
                    txid: "00".repeat(32),
                    vout: 0,
                },
                amount_sats: 5_000_000_000,
                script_pubkey_hex: "51".to_string(),
                height: 101,
                coinbase: false,
            }],
            tx_hex: "00".to_string(),
            flags: vec!["MANDATORY_SCRIPT_VERIFY_FLAGS".to_string()],
            context: None,
            core_template: None,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn json_roundtrip_and_sorted_load() {
        let temp = std::env::temp_dir().join(format!("jb-corpus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let mut a = sample_case();
        a.id = "b".to_string();
        let mut b = sample_case();
        b.id = "a".to_string();
        std::fs::write(
            temp.join("b.json"),
            serde_json::to_vec(&a).expect("serialize a"),
        )
        .expect("write b.json");
        std::fs::write(
            temp.join("a.json"),
            serde_json::to_vec(&b).expect("serialize b"),
        )
        .expect("write a.json");

        let loaded = load_corpus(&temp).expect("load corpus");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, "a");
        assert_eq!(loaded[1].id, "b");
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn writes_event_artifacts() {
        let temp = std::env::temp_dir().join(format!("jb-artifacts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("create artifact dir");

        let case = sample_case();
        let event = DivergenceEvent {
            testcase_id: case.id.clone(),
            core: ExecResult::ok(),
            rust: ExecResult::err("mismatch"),
            core_allowed: true,
            rust_ok: false,
            core_reason: None,
            rust_reason: Some("mismatch".to_string()),
            normalized_class: "UNCLASSIFIED".to_string(),
            mutations_applied: Vec::new(),
            diff_summary: "ok mismatch".to_string(),
            timestamp: Utc::now(),
            artifacts: vec![PathBuf::from("placeholder")],
        };
        let path = write_divergence_event(&temp, &event, &case).expect("write event");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn rejects_path_traversal_testcase_ids() {
        let temp = std::env::temp_dir().join(format!("jb-artifacts-trav-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("create artifact dir");

        let case = sample_case();
        for bad_id in ["../escape", "..\\escape", "a/b", "C:evil", "", ".", ".."] {
            let event = DivergenceEvent {
                testcase_id: bad_id.to_string(),
                core: ExecResult::ok(),
                rust: ExecResult::err("mismatch"),
                core_allowed: true,
                rust_ok: false,
                core_reason: None,
                rust_reason: Some("mismatch".to_string()),
                normalized_class: "UNCLASSIFIED".to_string(),
                mutations_applied: Vec::new(),
                diff_summary: "ok mismatch".to_string(),
                timestamp: Utc::now(),
                artifacts: vec![],
            };
            assert!(
                write_divergence_event(&temp, &event, &case).is_err(),
                "expected traversal id {bad_id:?} to be rejected"
            );
        }
        let _ = std::fs::remove_dir_all(&temp);
    }
}
