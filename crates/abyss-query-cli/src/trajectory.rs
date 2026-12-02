//! Follow the selected exchange's context ancestry using canonical segment reads.

mod evaluate;

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use abyss_data_client::{ApiEndpoint, DataClient, query::PreviewQuery};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use self::evaluate::{Assessment, Outcome, Preview};
use crate::{budget::OutputBudget, error::QueryError as Error, output::Output};

#[derive(Deserialize)]
struct Exchange {
    id: String,
    base: Option<String>,
    base_segment: Option<String>,
    no_base_reason: Option<String>,
    rule: Option<String>,
    request: Option<Preview>,
    response: Option<Preview>,
    request_pk: Option<Uuid>,
    response_pk: Option<Uuid>,
}

impl Exchange {
    fn evidence(&self) -> Option<Uuid> {
        self.response_pk.or(self.request_pk)
    }
}

/// Read the tip first. Each additional segment read supplies the ancestor and
/// its preceding exchanges, including fork points in the middle of a segment.
struct Branch<'a> {
    client: &'a DataClient,
    session: Uuid,
    budget: OutputBudget,
}

impl Branch<'_> {
    fn segment(&mut self, head: &str) -> Result<HashMap<String, Exchange>, Error> {
        let segment = self.client.segment(
            self.session,
            head,
            &PreviewQuery {
                entries: None,
                text_preview: Some(0),
            },
        )?;
        self.budget.include(&segment)?;
        if segment.session_pk != self.session
            || segment.exchanges.first().and_then(|x| x["id"].as_str()) != Some(head)
        {
            return Err(Error::Protocol(
                "segment does not start at the requested exchange",
            ));
        }
        segment
            .exchanges
            .into_iter()
            .map(|value| {
                let exchange: Exchange = serde_json::from_value(value)
                    .map_err(|_| Error::Protocol("invalid trajectory exchange"))?;
                Ok((exchange.id.clone(), exchange))
            })
            .collect()
    }

    fn evaluate(&mut self, tip: &str, expected: &[String]) -> Result<Outcome, Error> {
        let mut segment = self.segment(tip)?;
        let mut cursor = tip.to_owned();
        let mut chain = Vec::new();
        let mut visited = HashSet::new();
        loop {
            let exchange = segment.remove(&cursor).ok_or(Error::Protocol(
                "branch changed during evaluation; query the completed session again",
            ))?;
            if !visited.insert(cursor) {
                return Ok(Outcome::gap("cyclic context ancestry", exchange.evidence()));
            }
            if !self.has_observed_ancestry(&exchange)? {
                return Ok(Outcome::gap(
                    "incomplete branch ancestry",
                    exchange.request_pk.or(exchange.response_pk),
                ));
            }
            let Some(parent) = exchange.base.clone() else {
                chain.push(exchange);
                break;
            };
            cursor = parent;
            if !segment.contains_key(&cursor) {
                segment = self.segment(
                    exchange
                        .base_segment
                        .as_deref()
                        .ok_or(Error::Protocol("parent exchange has no segment"))?,
                )?;
            }
            chain.push(exchange);
        }
        let mut assessment = Assessment::new(expected);
        for exchange in chain.iter().rev() {
            if let Some(outcome) = assessment.observe(exchange) {
                return Ok(outcome);
            }
        }
        Ok(assessment.finish())
    }

    fn has_observed_ancestry(&mut self, exchange: &Exchange) -> Result<bool, Error> {
        let Some(request) = &exchange.request else {
            return Ok(false);
        };
        if Some(request.event_pk) != exchange.request_pk {
            return Ok(false);
        }
        let supported = match (exchange.base.as_deref(), exchange.rule.as_deref()) {
            (Some(_), Some("pointer")) => return Ok(true),
            (Some(_), Some("results_only" | "last_output")) => request.is_complete(),
            (None, None) => {
                exchange.no_base_reason.as_deref() == Some("no_output")
                    && request.is_initial_request()
            }
            _ => false,
        };
        if !supported {
            return Ok(false);
        }
        // A dangling explicit parent can look like a root or an inferred base
        // when the server falls back to content identities. The pointer itself
        // is available on the request event, outside the segment preview.
        let event = self.client.event(request.event_pk)?;
        self.budget.include(&event)?;
        Ok(event.id == request.event_pk
            && event.session_pk == self.session
            && event
                .fields
                .get("previous_response_id")
                .is_none_or(serde_json::Value::is_null))
    }
}

pub fn check(
    client: &DataClient,
    endpoint: &ApiEndpoint,
    session: Uuid,
    tip: &str,
    file: &Path,
) -> Result<Output, Error> {
    let expected: Box<[String]> = serde_json::from_reader(std::fs::File::open(file)?)
        .map_err(|_| Error::Config("expected file must contain a JSON array of tool names"))?;
    if expected.iter().any(|name| name.trim().is_empty()) {
        return Err(Error::Config("expected tool names must be nonempty"));
    }
    let outcome = Branch {
        client,
        session,
        budget: OutputBudget::new(),
    }
    .evaluate(tip, &expected)?;
    let mut data = serde_json::to_value(&outcome)?;
    data["session_pk"] = json!(session);
    data["branch"] = json!(tip);
    if let Some(event) = outcome.event_pk() {
        data["evidence_url"] = json!(format!(
            "{}v1/agent-usage/events/{event}",
            endpoint.as_str()
        ));
    }
    let mut output = Output::new("sessions.check-trajectory", data);
    output.exit_code = outcome.exit_code();
    Ok(output)
}
