//! Command Code CLI identity and native session attribution for direct providers.

use abyss_plugin_protocol::event::{Conversation, EntryRole};

use super::{HarnessDetector, HarnessRequest, header};
use crate::{
    harness::{BuiltInHarness, HarnessDetection},
    http_metadata::leading_product_version,
};

pub(super) struct CommandCodeDetector;

impl HarnessDetector for CommandCodeDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        // The CLI leads its User-Agent with its own product; the AI SDK and
        // runtime tokens that follow are shared with other clients.
        let version =
            leading_product_version(header(request.headers, "user-agent")?, "command-code")
                .filter(|version| version.starts_with(|c: char| c.is_ascii_digit()))?;
        Some(HarnessDetection {
            harness_id: BuiltInHarness::CommandCodeCli.into(),
            version: Some(version.to_owned()),
        })
    }
}

/// Direct-provider requests declare the local session directory in the system prompt.
/// Read only the session UUID, before capture policy omits the system prompt.
pub(super) fn session_id(conversation: &Conversation) -> Option<&str> {
    conversation
        .entries
        .iter()
        // Responses `instructions` and AI SDK reasoning-model prompts arrive as developer entries.
        .filter(|entry| matches!(entry.role, EntryRole::System | EntryRole::Developer))
        .find_map(|entry| scratchpad_session(&entry.text))
}

fn scratchpad_session(prompt: &str) -> Option<&str> {
    let mut lines = prompt.lines();
    lines.find(|line| *line == "<scratchpad>")?;
    if lines.next()?
        != "Session scratchpad directory (also exported to shell commands as $COMMANDCODE_SCRATCHPAD):"
    {
        return None;
    }
    let mut path = lines.next()?.rsplit(['/', '\\']);
    if path.next()? != "scratchpad" {
        return None;
    }
    let session = path.next()?;
    (session.len() == 36 && uuid::Uuid::try_parse(session).is_ok()).then_some(session)
}

#[cfg(test)]
mod tests {
    use super::scratchpad_session;

    #[test]
    fn reads_only_the_uuid_parent_of_the_declared_scratchpad() {
        let id = "50967978-be85-4351-8a49-0ed7816a2794";
        let block = format!(
            "<scratchpad>\nSession scratchpad directory (also exported to shell commands as $COMMANDCODE_SCRATCHPAD):\n/tmp/commandcode-0/-work-project/{id}/scratchpad\n\nUse this directory for ALL temporary file needs.\n</scratchpad>"
        );
        assert_eq!(scratchpad_session(&block), Some(id));
        assert_eq!(scratchpad_session(&block.replace(id, "project")), None);
        assert_eq!(
            scratchpad_session(&block.replace("/scratchpad\n", "/tools\n")),
            None
        );
        assert_eq!(
            scratchpad_session(&format!("read /tmp/project/{id}/scratchpad")),
            None
        );
    }
}
