//! Selection through the routing worker's secret-free catalog projection.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::model_route::ModelRouteCommand;

#[derive(Default, Deserialize)]
pub(super) struct Routes {
    catalog: Catalog,
    selections: BTreeMap<String, Selection>,
}

#[derive(Default, Deserialize)]
struct Catalog {
    harness_providers: BTreeMap<String, Box<[String]>>,
    providers: BTreeMap<String, Provider>,
}

#[derive(Deserialize)]
struct Provider {
    credentials: BTreeMap<String, Credential>,
}

#[derive(Deserialize)]
struct Credential {
    configured: bool,
}

#[derive(Deserialize)]
struct Selection {
    provider: String,
    credential: String,
    /// Absent when requests keep the model chosen in the client.
    model: Option<String>,
}

/// The first model row routes the credential without pinning a model.
const FOLLOW_CLIENT: &str = "Follow client";

#[derive(Deserialize)]
pub(super) struct Model {
    id: String,
}

#[derive(Default)]
pub(super) enum Picker {
    #[default]
    Harness,
    Provider {
        harness: String,
    },
    Credential {
        harness: String,
        provider: String,
    },
    Model {
        harness: String,
        provider: String,
        credential: String,
        models: Box<[Model]>,
    },
}

impl Picker {
    pub(super) fn title(&self) -> String {
        match self {
            Self::Harness => "Model routes".into(),
            Self::Provider { harness } => format!("{harness}  /  Provider"),
            Self::Credential { harness, provider } => {
                format!("{harness}  /  {provider}  /  Credential")
            }
            Self::Model {
                harness,
                provider,
                credential,
                ..
            } => format!("{harness}  /  {provider}  /  {credential}  /  Model"),
        }
    }

    fn labels(&self, routes: &Routes) -> Box<[String]> {
        match self {
            Self::Harness => routes
                .catalog
                .harness_providers
                .keys()
                .map(|harness| {
                    routes.selections.get(harness).map_or_else(
                        || format!("{harness}    Original model"),
                        |s| {
                            format!(
                                "{harness}    {} / {} / {}",
                                s.provider,
                                s.credential,
                                s.model.as_deref().unwrap_or(FOLLOW_CLIENT)
                            )
                        },
                    )
                })
                .collect(),
            Self::Provider { harness } => std::iter::once("Original model".into())
                .chain(
                    routes
                        .catalog
                        .harness_providers
                        .get(harness)
                        .into_iter()
                        .flatten()
                        .cloned(),
                )
                .collect(),
            Self::Credential { provider, .. } => routes.credentials(provider).cloned().collect(),
            Self::Model { models, .. } => std::iter::once(FOLLOW_CLIENT.into())
                .chain(models.iter().map(|m| m.id.clone()))
                .collect(),
        }
    }

    /// Navigation keeps IDs separate from the formatted list text.
    pub(super) fn choose(&mut self, routes: &Routes, row: usize) -> Option<ModelRouteCommand> {
        match self {
            Self::Harness => {
                *self = Self::Provider {
                    harness: routes.catalog.harness_providers.keys().nth(row)?.clone(),
                }
            }
            Self::Provider { harness } => {
                if row == 0 {
                    return Some(ModelRouteCommand::Disable {
                        harness: harness.clone(),
                    });
                }
                *self = Self::Credential {
                    harness: harness.clone(),
                    provider: routes
                        .catalog
                        .harness_providers
                        .get(harness)?
                        .get(row.saturating_sub(1))?
                        .clone(),
                };
            }
            Self::Credential { harness, provider } => {
                let credential = routes.credentials(provider).nth(row)?.clone();
                let cmd = ModelRouteCommand::Models {
                    provider: provider.clone(),
                    credential: credential.clone(),
                };
                *self = Self::Model {
                    harness: harness.clone(),
                    provider: provider.clone(),
                    credential,
                    models: Box::default(),
                };
                return Some(cmd);
            }
            Self::Model { models, .. } => {
                let model = match row.checked_sub(1) {
                    None => None,
                    Some(index) => Some(models.get(index)?.id.clone()),
                };
                return self.selection(model);
            }
        }
        None
    }

    /// `None` routes the credential while keeping the client's model.
    pub(super) fn selection(&self, model: Option<String>) -> Option<ModelRouteCommand> {
        if let Self::Model {
            harness,
            provider,
            credential,
            ..
        } = self
        {
            return Some(ModelRouteCommand::Select {
                harness: harness.clone(),
                provider: provider.clone(),
                credential: credential.clone(),
                model,
            });
        }
        None
    }

    pub(super) fn back(&mut self) {
        *self = match self {
            Self::Harness | Self::Provider { .. } => Self::Harness,
            Self::Credential { harness, .. } => Self::Provider {
                harness: harness.clone(),
            },
            Self::Model {
                harness, provider, ..
            } => Self::Credential {
                harness: harness.clone(),
                provider: provider.clone(),
            },
        };
    }
}

/// The catalog and its current list of display labels change together when
/// the user navigates. An idle frame can borrow the visible rows directly.
#[derive(Default)]
pub(super) struct RouteMenu {
    catalog: Routes,
    pub picker: Picker,
    pub rows: Box<[String]>,
}

impl RouteMenu {
    pub fn load(&mut self, routes: Routes) {
        self.catalog = routes;
        self.picker = Picker::Harness;
        self.rows = self.picker.labels(&self.catalog);
    }

    pub fn models(&mut self, items: Box<[Model]>) {
        if let Picker::Model { models, .. } = &mut self.picker {
            *models = items;
            self.rows = self.picker.labels(&self.catalog);
        }
    }

    pub fn choose(&mut self, index: usize) -> Option<ModelRouteCommand> {
        let command = self.picker.choose(&self.catalog, index);
        self.rows = self.picker.labels(&self.catalog);
        command
    }

    pub fn back(&mut self) {
        self.picker.back();
        self.rows = self.picker.labels(&self.catalog);
    }
}

impl Routes {
    fn credentials<'a>(&'a self, provider: &str) -> impl Iterator<Item = &'a String> {
        self.catalog
            .providers
            .get(provider)
            .into_iter()
            .flat_map(|p| &p.credentials)
            .filter(|(_, c)| c.configured)
            .map(|(id, _)| id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_labels_distinguish_disabled_fixed_and_follow_client_routes() {
        let routes: Routes = serde_json::from_value(serde_json::json!({
            "catalog":{"harness_providers":{"claude-code":["relay"],"codex":["relay"],"gemini":["relay"]},
                "providers":{"relay":{"credentials":{"team":{"configured":true}}}}},
            "selections":{
                "claude-code":{"provider":"relay","credential":"team"},
                "codex":{"provider":"relay","credential":"team","model":"gpt-5.5"}
            }
        }))
        .unwrap();
        assert_eq!(
            &*Picker::Harness.labels(&routes),
            &[
                "claude-code    relay / team / Follow client",
                "codex    relay / team / gpt-5.5",
                "gemini    Original model",
            ]
        );
    }

    #[test]
    fn selection_follows_assignments_and_skips_unusable_credentials() {
        let routes = serde_json::from_value(serde_json::json!({
            "catalog":{"harness_providers":{"codex":["local"]},
                "providers":{"local":{"credentials":{"empty":{"configured":false},"team":{"configured":true}}}}},
            "selections":{}
        })).unwrap();
        let mut picker = Picker::Harness;
        assert!(picker.choose(&routes, 0).is_none());
        assert!(matches!(
            picker.choose(&routes, 0),
            Some(ModelRouteCommand::Disable { .. })
        ));
        assert!(picker.choose(&routes, 1).is_none());
        assert_eq!(&*picker.labels(&routes), &["team"]);
        assert!(matches!(
            picker.choose(&routes, 0),
            Some(ModelRouteCommand::Models { .. })
        ));
        assert!(
            matches!(picker.selection(Some("private-model".into())),Some(ModelRouteCommand::Select { harness,provider,credential,model }) if (harness.as_str(),provider.as_str(),credential.as_str(),model.as_deref())==("codex","local","team",Some("private-model")))
        );
        let mut menu = RouteMenu {
            catalog: routes,
            picker,
            rows: Box::default(),
        };
        menu.models(Box::new([Model {
            id: "listed-model".into(),
        }]));
        assert_eq!(&*menu.rows, &[FOLLOW_CLIENT, "listed-model"]);
        assert!(
            matches!(
                menu.picker.choose(&menu.catalog, 0),
                Some(ModelRouteCommand::Select { model: None, .. })
            ),
            "the first row follows the client"
        );
        assert!(
            matches!(menu.picker.choose(&menu.catalog, 1), Some(ModelRouteCommand::Select { model: Some(model), .. }) if model == "listed-model")
        );
        assert!(menu.picker.choose(&menu.catalog, 2).is_none());
        let mut picker = std::mem::take(&mut menu.picker);
        picker.back();
        assert_eq!(&*picker.labels(&menu.catalog), &["team"]);
    }
}
