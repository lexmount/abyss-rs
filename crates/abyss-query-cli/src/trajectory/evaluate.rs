//! Compare only emitted response entries, preserving repeated calls and their positions.

use super::Exchange;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
pub(super) struct Preview {
    pub(super) event_pk: Uuid,
    completeness: Option<String>,
    entries_total: usize,
    chunks: Box<[Chunk]>,
}

#[derive(Deserialize)]
struct Chunk {
    from: usize,
    entries: Box<[Entry]>,
}

#[derive(Deserialize)]
struct Entry {
    role: String,
    name: Option<String>,
}

impl Preview {
    /// An unkeyed tool result has no emitter lookup but still witnesses an
    /// earlier call, so this request cannot establish the start of a branch.
    pub(super) fn is_initial_request(&self) -> bool {
        self.is_complete()
            && self
                .chunks
                .iter()
                .flat_map(|chunk| &chunk.entries)
                .all(|entry| matches!(entry.role.as_str(), "system" | "developer" | "user"))
    }

    pub(super) fn is_complete(&self) -> bool {
        let mut next = 0_usize;
        self.completeness.as_deref() == Some("complete")
            && self.chunks.iter().all(|chunk| {
                let contiguous = chunk.from == next;
                next = next.saturating_add(chunk.entries.len());
                contiguous
            })
            && next == self.entries_total
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Outcome {
    Passed {
        steps: usize,
    },
    Mismatch {
        kind: Difference,
        step: usize,
        expected: Option<String>,
        actual: Option<String>,
        event_pk: Uuid,
        entry_index: Option<usize>,
    },
    Indeterminate {
        reason: &'static str,
        event_pk: Option<Uuid>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Difference {
    Different,
    Extra,
    Missing,
}

impl Outcome {
    pub(super) const fn gap(reason: &'static str, event_pk: Option<Uuid>) -> Self {
        Self::Indeterminate { reason, event_pk }
    }
    pub(super) const fn exit_code(&self) -> u8 {
        match self {
            Self::Passed { .. } => 0,
            Self::Mismatch { .. } => 11,
            Self::Indeterminate { .. } => 12,
        }
    }
    pub(super) const fn event_pk(&self) -> Option<Uuid> {
        match self {
            Self::Passed { .. } => None,
            Self::Mismatch { event_pk, .. } => Some(*event_pk),
            Self::Indeterminate { event_pk, .. } => *event_pk,
        }
    }
}

pub(super) struct Assessment<'a> {
    expected: &'a [String],
    matched: usize,
    last: Option<Uuid>,
}

impl<'a> Assessment<'a> {
    pub(super) const fn new(expected: &'a [String]) -> Self {
        Self {
            expected,
            matched: 0,
            last: None,
        }
    }
    pub(super) fn observe(&mut self, exchange: &Exchange) -> Option<Outcome> {
        let Some(response) = &exchange.response else {
            return Some(Outcome::gap("missing response", exchange.evidence()));
        };
        if Some(response.event_pk) != exchange.response_pk || !response.is_complete() {
            return Some(Outcome::gap("incomplete response", exchange.evidence()));
        }
        self.last = Some(response.event_pk);
        for (index, entry) in response
            .chunks
            .iter()
            .flat_map(|chunk| &chunk.entries)
            .enumerate()
        {
            match entry.role.as_str() {
                "tool_call" => (),
                "system" | "developer" | "user" | "assistant" | "reasoning" | "tool_result" => {
                    continue;
                }
                _ => return Some(Outcome::gap("unknown entry role", self.last)),
            }
            let Some(name) = entry.name.as_ref().filter(|name| !name.trim().is_empty()) else {
                return Some(Outcome::gap("unnamed tool call", self.last));
            };
            let expected = self.expected.get(self.matched);
            if Some(name) != expected {
                return Some(Outcome::Mismatch {
                    kind: if expected.is_some() {
                        Difference::Different
                    } else {
                        Difference::Extra
                    },
                    step: self.matched.saturating_add(1),
                    expected: expected.cloned(),
                    actual: Some(name.clone()),
                    event_pk: response.event_pk,
                    entry_index: Some(index),
                });
            }
            self.matched = self.matched.saturating_add(1);
        }
        None
    }
    pub(super) fn finish(&self) -> Outcome {
        let Some(event_pk) = self.last.filter(|_| self.matched > 0) else {
            return Outcome::gap("no tool-call evidence", self.last);
        };
        self.expected.get(self.matched).map_or(
            Outcome::Passed {
                steps: self.matched,
            },
            |expected| Outcome::Mismatch {
                kind: Difference::Missing,
                step: self.matched.saturating_add(1),
                expected: Some(expected.clone()),
                actual: None,
                event_pk,
                entry_index: None,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Assessment, Exchange};
    use serde_json::{Value, json};
    use uuid::Uuid;

    fn evaluate(entries: &Value, expected: &[&str], completeness: &str) -> Value {
        let pk = Uuid::nil();
        let preview = json!({"event_pk": pk, "completeness":completeness,
            "entries_total":entries.as_array().expect("entries array").len(),
            "chunks":[{"from":0_usize,"entries":entries}]});
        let exchange: Exchange = serde_json::from_value(json!({"id":"root","response_pk":pk,
            "response":preview}))
        .expect("exchange");
        let expected: Vec<_> = expected.iter().map(ToString::to_string).collect();
        let mut assessment = Assessment::new(&expected);
        serde_json::to_value(
            assessment
                .observe(&exchange)
                .unwrap_or_else(|| assessment.finish()),
        )
        .expect("outcome")
    }

    #[test]
    fn identifies_first_difference_and_retains_distinct_repeated_calls() {
        let calls = json!([{"role":"assistant"},{"role":"tool_call","name":"find"},{"role":"tool_call","name":"find"}]);
        let matched = evaluate(&calls, &["find", "find"], "complete");
        assert_eq!(matched["steps"], 2_usize, "retain identical names");
        let mismatch = evaluate(&calls, &["confirm"], "complete");
        assert_eq!(mismatch["step"], 1_usize, "one-based first differing step");
        assert_eq!(
            mismatch["entry_index"], 1_usize,
            "index includes assistant entries"
        );
        let extra = evaluate(&calls, &["find"], "complete");
        assert_eq!(extra["kind"], "extra", "actual outlasts expected");
        let missing = evaluate(&calls, &["find", "find", "confirm"], "complete");
        assert_eq!(missing["kind"], "missing", "expected outlasts actual");
        assert_eq!(missing["step"], 3_usize, "first missing step");
    }

    #[test]
    fn incomplete_and_unidentifiable_evidence_never_pass() {
        for (entries, completeness) in [
            (json!([{"role":"assistant"}]), "complete"),
            (json!([{"role":"tool_call","name":"find"}]), "partial"),
            (json!([{"role":"tool_call"}]), "complete"),
            (json!([{"role":"unknown"}]), "complete"),
        ] {
            assert_eq!(
                evaluate(&entries, &["find"], completeness)["status"],
                "indeterminate",
                "missing evidence"
            );
        }
    }
}
