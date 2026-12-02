//! Offline cases that compare public hook events against operator-specified fields.

mod exchange;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    path::{Path, PathBuf},
};
use tokio::runtime::{Builder, Runtime};

use crate::{error::CliError, local_config::LocalRuntimePolicy};
use exchange::FixtureExchange;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    policy: PathBuf,
    exchange: PathBuf,
    expect: Box<[BTreeMap<String, Value>]>,
}

/// Checks every case so one failing policy does not hide later regressions.
pub fn run(cases: &[PathBuf]) -> Result<(), CliError> {
    let runtime = Builder::new_current_thread().build()?;
    let mut passed = true;
    for path in cases {
        match Case::check(path, &runtime) {
            Ok(failures) if failures.is_empty() => println!("PASS {}", path.display()),
            Ok(failures) => {
                for failure in failures {
                    eprintln!("FAIL {} {failure}", path.display());
                }
                passed = false;
            }
            Err(error) => {
                eprintln!("FAIL {} {error}", path.display());
                passed = false;
            }
        }
    }
    if passed {
        Ok(())
    } else {
        Err(CliError::CaptureFixturesFailed)
    }
}

impl Case {
    fn check(path: &Path, runtime: &Runtime) -> Result<Vec<String>, Box<dyn Error>> {
        let case: Self = read_json(path)?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        let policy_path = base.join(&case.policy);
        let policy = LocalRuntimePolicy::load_required(&policy_path)?;
        let fixture: FixtureExchange = read_json(&base.join(&case.exchange))?;
        let events = runtime.block_on(fixture.events(policy.hooks))?;
        Ok(case.compare(&events))
    }

    fn compare(&self, events: &[Value]) -> Vec<String> {
        let mut failures = Vec::new();
        if events.len() != self.expect.len() {
            failures.push(format!(
                "event count: expected {}, got {}",
                self.expect.len(),
                events.len()
            ));
        }
        for (index, (fields, event)) in self.expect.iter().zip(events).enumerate() {
            for (pointer, expected) in fields {
                let observed = event.pointer(pointer);
                if observed != Some(expected) {
                    let observed =
                        observed.map_or_else(|| "<missing>".to_owned(), Value::to_string);
                    failures.push(format!(
                        "event[{index}]{pointer}: expected {expected}, got {observed}"
                    ));
                }
            }
        }
        failures
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, Box<dyn Error>> {
    let bytes = fs::read(path).map_err(|e| CliError::filesystem("read fixture", path, e))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn missing_fields_differ_from_null_and_event_count_is_exact() {
        let case: Case = serde_json::from_value(json!({
            "policy":"unused", "exchange":"unused",
            "expect":[{"/a~1b":null,"/absent":null}, {}]
        }))
        .unwrap();
        assert_eq!(
            case.compare(&[json!({"a/b":null})]),
            [
                "event count: expected 2, got 1",
                "event[0]/absent: expected null, got <missing>"
            ]
        );
    }
}
