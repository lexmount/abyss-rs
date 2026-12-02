//! Compare only emitted response entries, preserving repeated calls and their positions.

use super::Exchange;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
    call_id: Option<String>,
    item_id: Option<String>,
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

/// Keep references to the normalized entries until the entire lineage has
/// been checked. An unmatched result in a later replay can expose an earlier
/// hole and invalidate a seemingly conclusive positional comparison.
pub(super) struct Assessment<'a> {
    expected: &'a [String],
    calls: Vec<RecordedCall<'a>>,
    by_call_id: HashMap<&'a str, &'a str>,
    by_item_id: HashMap<&'a str, &'a str>,
    last: Option<Uuid>,
}

struct RecordedCall<'a> {
    name: &'a str,
    event_pk: Uuid,
    entry_index: usize,
}

impl<'a> Assessment<'a> {
    pub(super) fn new(expected: &'a [String]) -> Self {
        Self {
            expected,
            calls: Vec::new(),
            by_call_id: HashMap::new(),
            by_item_id: HashMap::new(),
            last: None,
        }
    }

    fn has_emitter(&self, entry: &Entry) -> bool {
        let call_id = entry.call_id.as_deref().filter(|id| !id.is_empty());
        if entry.role == "tool_result" {
            // A tool result's item_id identifies the result itself.
            return call_id.is_some_and(|id| self.by_call_id.contains_key(id));
        }
        let emitter = call_id.map_or_else(
            || {
                entry
                    .item_id
                    .as_deref()
                    .and_then(|id| self.by_item_id.get(id))
            },
            |id| self.by_call_id.get(id),
        );
        emitter.is_some_and(|&name| entry.name.as_deref().is_none_or(|replay| replay == name))
    }

    pub(super) fn observe(&mut self, exchange: &'a Exchange) -> Option<Outcome> {
        if let Some(request) = &exchange.request {
            let gap = request
                .chunks
                .iter()
                .flat_map(|chunk| &chunk.entries)
                .any(|entry| {
                    matches!(entry.role.as_str(), "tool_result" | "tool_call")
                        && !self.has_emitter(entry)
                });
            if gap {
                return Some(Outcome::gap(
                    "request refers to an unobserved tool call",
                    Some(request.event_pk),
                ));
            }
        }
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
                "tool_result" if !self.has_emitter(entry) => {
                    return Some(Outcome::gap(
                        "response refers to an unobserved tool call",
                        self.last,
                    ));
                }
                "system" | "developer" | "user" | "assistant" | "reasoning" | "tool_result" => {
                    continue;
                }
                _ => return Some(Outcome::gap("unknown entry role", self.last)),
            }
            let Some(name) = entry.name.as_deref().filter(|name| !name.trim().is_empty()) else {
                return Some(Outcome::gap("unnamed tool call", self.last));
            };
            self.calls.push(RecordedCall {
                name,
                event_pk: response.event_pk,
                entry_index: index,
            });
            if let Some(id) = entry.call_id.as_deref().filter(|id| !id.is_empty()) {
                self.by_call_id.insert(id, name);
            }
            if let Some(id) = entry.item_id.as_deref().filter(|id| !id.is_empty()) {
                self.by_item_id.insert(id, name);
            }
        }
        None
    }

    pub(super) fn finish(&self) -> Outcome {
        let Some(last) = self.last.filter(|_| !self.calls.is_empty()) else {
            return Outcome::gap("no tool-call evidence", self.last);
        };
        for (index, call) in self.calls.iter().enumerate() {
            let expected = self.expected.get(index);
            if expected.map(String::as_str) != Some(call.name) {
                return Outcome::Mismatch {
                    kind: if expected.is_some() {
                        Difference::Different
                    } else {
                        Difference::Extra
                    },
                    step: index.saturating_add(1),
                    expected: expected.cloned(),
                    actual: Some(call.name.to_owned()),
                    event_pk: call.event_pk,
                    entry_index: Some(call.entry_index),
                };
            }
        }
        self.expected.get(self.calls.len()).map_or(
            Outcome::Passed {
                steps: self.calls.len(),
            },
            |expected| Outcome::Mismatch {
                kind: Difference::Missing,
                step: self.calls.len().saturating_add(1),
                expected: Some(expected.clone()),
                actual: None,
                event_pk: last,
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
