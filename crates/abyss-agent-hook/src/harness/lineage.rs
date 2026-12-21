//! Session lineage of nested subagents that run in their own conversations.
//!
//! An Agent such as `CodeBuddy` CLI declares, for a subagent call, only the
//! conversation that launched the subagent. When subagents nest, that
//! conversation is itself a subagent, and no header names the session at the
//! root. A parent subagent makes its own model calls before it can launch a
//! child, so the lineage recorded from earlier calls resolves the child's
//! session and parent subagent. The record is bounded and process-local; after
//! a broker restart, a child of a subagent first seen before the restart keeps
//! its declared parent conversation as its session.

use std::collections::{HashMap, VecDeque};

use parking_lot::Mutex;

use super::{AgentDeclaration, LaunchedSubagent};

/// Most subagent conversations remembered at once; the oldest is forgotten first.
const MAX_SUBAGENTS: usize = 4096;

/// Subagent conversations seen in declarations and the sessions they belong to.
#[derive(Default)]
pub struct SubagentLineage {
    sessions: Mutex<SubagentSessions>,
}

#[derive(Default)]
struct SubagentSessions {
    session_of: HashMap<String, String>,
    insertion_order: VecDeque<String>,
}

impl SubagentLineage {
    /// Resolves a launched subagent into its subagent, session and parent
    /// subagent, and remembers the subagent's session for its own children.
    /// A launcher that is a known subagent is the parent, and its session is
    /// the subagent's; any other launcher is the session itself.
    #[must_use]
    pub fn resolve(&self, mut declaration: AgentDeclaration) -> AgentDeclaration {
        let Some(LaunchedSubagent {
            conversation_id,
            launcher_conversation_id: launcher,
        }) = declaration.launched_subagent.take()
        else {
            return declaration;
        };
        let mut sessions = self.sessions.lock();
        let session = match sessions.session_of.get(&launcher).cloned() {
            Some(session) => {
                declaration.parent_subagent_id = Some(launcher);
                session
            }
            None => launcher,
        };
        sessions.record(&conversation_id, &session);
        drop(sessions);
        declaration.subagent_id = Some(conversation_id);
        declaration.session_id = Some(session);
        declaration
    }
}

impl SubagentSessions {
    fn record(&mut self, subagent: &str, session: &str) {
        if let Some(known) = self.session_of.get_mut(subagent) {
            session.clone_into(known);
            return;
        }
        if self.insertion_order.len() == MAX_SUBAGENTS
            && let Some(oldest) = self.insertion_order.pop_front()
        {
            self.session_of.remove(&oldest);
        }
        self.session_of
            .insert(subagent.to_owned(), session.to_owned());
        self.insertion_order.push_back(subagent.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_SUBAGENTS, SubagentLineage};
    use crate::harness::{AgentDeclaration, LaunchedSubagent};

    /// What the Agent declares for a subagent call.
    fn declared(conversation: &str, launcher: &str) -> AgentDeclaration {
        AgentDeclaration {
            launched_subagent: Some(LaunchedSubagent {
                conversation_id: conversation.to_owned(),
                launcher_conversation_id: launcher.to_owned(),
            }),
            turn_id: Some("turn".to_owned()),
            ..AgentDeclaration::default()
        }
    }

    /// The resolved declaration of a subagent call.
    fn resolved(conversation: &str, session: &str, parent: Option<&str>) -> AgentDeclaration {
        AgentDeclaration {
            session_id: Some(session.to_owned()),
            subagent_id: Some(conversation.to_owned()),
            parent_subagent_id: parent.map(str::to_owned),
            turn_id: Some("turn".to_owned()),
            ..AgentDeclaration::default()
        }
    }

    #[test]
    fn nested_subagents_resolve_to_the_root_session_and_their_parent() {
        let lineage = SubagentLineage::default();
        assert_eq!(
            lineage.resolve(declared("child", "main")),
            resolved("child", "main", None)
        );
        for (conversation, parent) in [("grandchild", "child"), ("great", "grandchild")] {
            assert_eq!(
                lineage.resolve(declared(conversation, parent)),
                resolved(conversation, "main", Some(parent))
            );
        }
        // Repeated calls of a known subagent keep their resolution.
        assert_eq!(
            lineage.resolve(declared("grandchild", "child")),
            resolved("grandchild", "main", Some("child"))
        );
    }

    #[test]
    fn declarations_without_a_launcher_are_unchanged() {
        let lineage = SubagentLineage::default();
        assert_eq!(
            lineage.resolve(declared("child", "main")),
            resolved("child", "main", None)
        );
        for declaration in [
            AgentDeclaration::default(),
            AgentDeclaration {
                subagent_id: Some("other".to_owned()),
                turn_id: Some("turn".to_owned()),
                ..AgentDeclaration::default()
            },
            // Another Agent's own subagent and parent pass through unchanged.
            AgentDeclaration {
                subagent_id: Some("child".to_owned()),
                parent_subagent_id: Some("parent".to_owned()),
                ..AgentDeclaration::default()
            },
        ] {
            assert_eq!(lineage.resolve(declaration.clone()), declaration);
        }
    }

    #[test]
    fn the_oldest_subagent_is_forgotten_beyond_the_bound() {
        let lineage = SubagentLineage::default();
        (0..=MAX_SUBAGENTS).for_each(|index| {
            let child = format!("child-{index}");
            assert_eq!(
                lineage.resolve(declared(&child, "main")),
                resolved(&child, "main", None)
            );
        });
        // The forgotten launcher is taken as the session, without a parent.
        assert_eq!(
            lineage.resolve(declared("late", "child-0")),
            resolved("late", "child-0", None)
        );
        let newest = format!("child-{MAX_SUBAGENTS}");
        assert_eq!(
            lineage.resolve(declared("late-2", &newest)),
            resolved("late-2", "main", Some(&newest))
        );
    }
}
