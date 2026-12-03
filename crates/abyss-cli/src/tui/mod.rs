//! Interactive endpoint dashboard. The foreground owns terminal state and input.

mod routes;
mod service;
mod settings;
mod view;

use std::{
    collections::VecDeque,
    io::{self, IsTerminal as _},
    time::Duration,
};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::DefaultTerminal;
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};

use crate::{
    broker::ProxyLifecycle, error::CliError, model_route::ModelRouteCommand, paths::CliPaths,
};
use abyss_delivery_plugin::connectors::{
    Authentication, ConnectorChange, ConnectorInfo, event_subscription,
};
use routes::{Picker, RouteMenu};
use service::{Action, ActionSender, Reply, Sample, Service, Update};
use settings::{Setting, Toggle};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Home,
    Routes,
    Settings,
    Connectors,
}

impl Page {
    const ALL: [Self; 4] = [Self::Home, Self::Routes, Self::Settings, Self::Connectors];

    const fn next(self, reverse: bool) -> Self {
        match (self, reverse) {
            (Self::Home, false) | (Self::Settings, true) => Self::Routes,
            (Self::Routes, false) | (Self::Connectors, true) => Self::Settings,
            (Self::Settings, false) | (Self::Home, true) => Self::Connectors,
            (Self::Connectors, false) | (Self::Routes, true) => Self::Home,
        }
    }
}

enum Input {
    ConnectorUrl(String),
    ConnectorAuth { url: String, token: String },
    Catalog(String),
    Model(String),
}

struct Pending {
    page: Page,
    generation: u64,
    write: bool,
}

#[derive(Default)]
struct App {
    page: Page,
    sample: Option<Sample>,
    connection: Option<String>,
    history: VecDeque<(u64, u64)>,
    connectors: Box<[ConnectorInfo]>,
    connector_pid: Option<u32>,
    routes: RouteMenu,
    settings: Box<[(Setting, Toggle)]>,
    row: usize,
    generation: u64,
    pending: Option<Pending>,
    refresh_deferred: bool,
    message: Option<String>,
    input: Option<Input>,
}

impl App {
    fn update(&mut self, update: Update, actions: &ActionSender) {
        match update {
            Update::Sample(result) => {
                let previous_pid = self.sample.as_ref().and_then(Sample::control_pid);
                self.sample(result);
                if self.page == Page::Connectors {
                    return;
                }
                let pid = self.control_pid();
                if pid != previous_pid {
                    self.generation = self.generation.wrapping_add(1);
                    self.message = None;
                    self.connectors = Box::default();
                    if matches!(
                        self.input,
                        Some(Input::ConnectorUrl(_) | Input::ConnectorAuth { .. })
                    ) {
                        self.input = None;
                    }
                    self.settings = Box::default();
                    self.routes = RouteMenu::default();
                    if matches!(self.input, Some(Input::Model(_))) {
                        self.input = None;
                        self.message = Some("Broker changed. Select the model route again.".into());
                    }
                    self.row = 0;
                    self.refresh_deferred = true;
                }
                if self.refresh_deferred && pid.is_some() && self.pending.is_none() {
                    self.refresh(actions);
                }
            }
            Update::Reply(result) => {
                // At most one command is in flight. Its generation identifies the
                // broker whose data the user saw when issuing it.
                let Some(pending) = self.pending.take() else {
                    return;
                };
                if pending.generation != self.generation || pending.page != self.page {
                    self.refresh(actions);
                    if pending.write && self.input.is_some() {
                        self.message =
                            Some("Broker changed. Verify the import before retrying.".into());
                    }
                    return;
                }
                match result {
                    Ok(Reply::Settings { rows, notice }) => {
                        self.message = notice;
                        self.row = self.row.min(rows.len().saturating_sub(1));
                        self.settings = rows;
                    }
                    Ok(Reply::Routes(routes)) => {
                        if pending.write {
                            self.input = None;
                        }
                        self.routes.load(routes);
                        self.row = 0;
                    }
                    Ok(Reply::Connectors(pid, rows)) => {
                        self.connector_pid = Some(pid);
                        if pending.write {
                            self.input = None;
                        }
                        self.row = self.row.min(rows.len().saturating_sub(1));
                        self.connectors = rows;
                    }
                    Ok(Reply::Models(items)) => self.routes.models(items),
                    Err(error) => {
                        if self.page == Page::Connectors && !pending.write {
                            self.connector_pid = None;
                            self.connectors = Box::default();
                        }
                        self.message = Some(error.to_string());
                    }
                }
            }
        }
    }

    fn sample(&mut self, result: Result<Option<Sample>, CliError>) {
        self.connection = None;
        match result {
            Ok(Some(sample)) => {
                if self
                    .sample
                    .as_ref()
                    .is_none_or(|old| old.status.process_id != sample.status.process_id)
                {
                    self.history.clear();
                }
                if self.history.len() >= 90 {
                    self.history.pop_front();
                }
                self.history.push_back((
                    sample.traffic.upload_bytes_per_second,
                    sample.traffic.download_bytes_per_second,
                ));
                self.sample = Some(sample);
            }
            other => {
                self.sample = None;
                self.history.clear();
                self.connection = Some(other.err().map_or_else(
                    || "Broker offline · abyss proxy start".into(),
                    |e| e.to_string(),
                ));
            }
        }
    }

    fn live(&self) -> Option<&Sample> {
        self.sample
            .as_ref()
            .filter(|s| s.received.elapsed() < Duration::from_secs(5))
    }

    fn control_pid(&self) -> Option<u32> {
        if self.page == Page::Connectors {
            return self.connector_pid;
        }
        self.live().and_then(Sample::control_pid)
    }

    fn write_pending(&self) -> bool {
        self.pending.as_ref().is_some_and(|pending| pending.write)
    }

    fn notice(&self) -> Option<&String> {
        match self.page {
            Page::Connectors => self.message.as_ref(),
            _ => self.message.as_ref().or(self.connection.as_ref()),
        }
    }

    fn status(&self) -> &'static str {
        if self.page == Page::Connectors {
            return if self.connector_pid.is_some() {
                "Online"
            } else if self.message.is_some() {
                "Offline"
            } else {
                "Connecting"
            };
        }
        if let Some(s) = self.live() {
            return match s.status.lifecycle {
                ProxyLifecycle::Running => "Online",
                ProxyLifecycle::Stopped => "Proxy stopped",
            };
        }
        if self.sample.is_some() {
            "Stale"
        } else if self.connection.is_some() {
            "Offline"
        } else {
            "Connecting"
        }
    }

    fn refresh(&mut self, actions: &ActionSender) {
        self.refresh_deferred = false;
        let action = match self.page {
            Page::Routes => Action::Routes(ModelRouteCommand::State),
            Page::Settings => Action::Settings,
            Page::Connectors => Action::Connectors(None),
            Page::Home => return,
        };
        if self.page == Page::Connectors || self.control_pid().is_some() {
            self.submit(action, actions);
        } else {
            self.refresh_deferred = true;
        }
    }

    fn submit(&mut self, action: Action, actions: &ActionSender) {
        let Some(pid) = self
            .control_pid()
            .or_else(|| matches!(action, Action::Connectors(None)).then_some(0))
        else {
            return;
        };
        let write = action.is_write();
        self.message = None;
        if actions.send((pid, action)).is_ok() {
            self.pending = Some(Pending {
                page: self.page,
                generation: self.generation,
                write,
            });
        } else {
            self.message = Some("Control worker unavailable".into());
        }
    }

    fn count(&self) -> usize {
        match self.page {
            Page::Routes => self.routes.rows.len(),
            Page::Settings => self.settings.len(),
            Page::Connectors => self.connectors.len(),
            Page::Home => self
                .live()
                .and_then(|s| s.traffic.observed_agents.as_deref())
                .map_or(0, <[String]>::len),
        }
    }

    fn activate(&mut self, actions: &ActionSender) {
        match self.page {
            Page::Connectors => {
                if let Some(row) = self.connectors.get(self.row) {
                    self.submit(
                        Action::Connectors(Some(ConnectorChange::SetEnabled {
                            id: row.id.clone(),
                            enabled: !row.enabled,
                        })),
                        actions,
                    );
                }
            }
            Page::Settings => {
                if let Some((setting, enabled)) = self.settings.get(self.row) {
                    self.submit(
                        Action::Set(setting.clone(), enabled.enable_on_toggle()),
                        actions,
                    );
                }
            }
            Page::Routes => {
                let command = self.routes.choose(self.row);
                self.row = 0;
                if let Some(command) = command {
                    self.submit(Action::Routes(command), actions);
                }
            }
            Page::Home => {}
        }
    }

    fn edit(&mut self, key: KeyCode, actions: &ActionSender) {
        if self.write_pending() {
            return;
        }
        if key == KeyCode::Esc {
            self.input = None;
            return;
        }
        let Some(input) = &mut self.input else {
            return;
        };
        let text = match input {
            Input::Model(text) | Input::Catalog(text) | Input::ConnectorUrl(text) => text,
            Input::ConnectorAuth { token, .. } => token,
        };
        match key {
            KeyCode::Char(c) if !c.is_control() => text.push(c),
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Enter if self.pending.is_none() => {
                if let Input::ConnectorAuth { url, token } = input {
                    let auth = if token.is_empty() {
                        Authentication::None
                    } else {
                        Authentication::Bearer {
                            token: token.clone(),
                        }
                    };
                    let change = ConnectorChange::Add {
                        url: url.clone(),
                        callbacks: event_subscription(),
                        auth,
                    };
                    self.submit(Action::Connectors(Some(change)), actions);
                    return;
                }
                let command = match input {
                    Input::ConnectorUrl(url) if !url.trim().is_empty() => {
                        self.input = Some(Input::ConnectorAuth {
                            url: url.clone(),
                            token: String::new(),
                        });
                        return;
                    }
                    Input::ConnectorUrl(_) | Input::ConnectorAuth { .. } => None,
                    Input::Catalog(path) if path.trim().is_empty() => None,
                    Input::Model(model) if model.trim().is_empty() => None,
                    Input::Catalog(path) => Some(ModelRouteCommand::ImportFile {
                        file: path.as_str().into(),
                    }),
                    Input::Model(model) => self.routes.picker.selection(model.clone()),
                };
                if let Some(command) = command {
                    self.submit(Action::Routes(command), actions);
                }
            }
            _ => {}
        }
    }

    fn key(&mut self, key: KeyEvent, controls_visible: bool, actions: &ActionSender) -> bool {
        if key.kind != KeyEventKind::Press {
            return true;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return false;
        }
        if !controls_visible {
            return key.code != KeyCode::Char('q');
        }
        if self.input.is_some() {
            self.edit(key.code, actions);
            return true;
        }
        if key.code == KeyCode::Char('q') {
            return false;
        }
        if self.write_pending() {
            return true;
        }
        let target = match key.code {
            KeyCode::Tab | KeyCode::Right => Some(self.page.next(false)),
            KeyCode::BackTab | KeyCode::Left => Some(self.page.next(true)),
            KeyCode::Char(c) => Self::numbered_page(c),
            _ => None,
        };
        if let Some(page) = target {
            if page == Page::Connectors {
                self.connector_pid = None;
                self.connectors = Box::default();
            }
            self.page = page;
            self.row = 0;
            self.message = None;
            if self.pending.is_none() {
                self.refresh(actions);
            }
            return true;
        }
        if key.code == KeyCode::Char('r') && self.page == Page::Connectors && self.pending.is_none()
        {
            self.refresh(actions);
            return true;
        }
        if (self.pending.is_some() || self.control_pid().is_none())
            && matches!(self.page, Page::Routes | Page::Settings | Page::Connectors)
        {
            return true;
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.row = self.row.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                self.row = self
                    .row
                    .saturating_add(1)
                    .min(self.count().saturating_sub(1));
            }
            KeyCode::Char('a') if self.page == Page::Connectors => {
                self.input = Some(Input::ConnectorUrl(String::new()));
            }
            KeyCode::Char('d') if self.page == Page::Connectors => {
                if let Some(row) = self.connectors.get(self.row) {
                    self.submit(
                        Action::Connectors(Some(ConnectorChange::Delete { id: row.id.clone() })),
                        actions,
                    );
                }
            }
            KeyCode::Char('r') => self.refresh(actions),
            KeyCode::Enter | KeyCode::Char(' ') => self.activate(actions),
            KeyCode::Esc if self.page == Page::Routes => {
                self.routes.back();
                self.row = 0;
                self.message = None;
            }
            KeyCode::Char('i') if self.page == Page::Routes => {
                self.input = Some(Input::Catalog(String::new()));
            }
            KeyCode::Char('m')
                if self.page == Page::Routes
                    && matches!(self.routes.picker, Picker::Model { .. }) =>
            {
                self.input = Some(Input::Model(String::new()));
            }
            _ => {}
        }
        true
    }

    fn numbered_page(c: char) -> Option<Page> {
        Page::ALL
            .get(usize::try_from(c.to_digit(10)?).ok()?.checked_sub(1)?)
            .copied()
    }
}

pub fn run() -> Result<(), CliError> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(CliError::InvalidConfiguration(
            "abyss tui requires an interactive terminal".into(),
        ));
    }
    let paths = CliPaths::from_env()?;
    let transport = crate::broker::BrokerClient::transport()?;
    let mut signals = Signals::new([SIGTERM, SIGHUP, SIGINT])?;
    let mut terminal = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
    let service = Service::start(paths, transport);
    let mut app = App::default();
    let result = event_loop(&mut terminal, &service, &mut app, &mut signals);
    let restored = ratatui::try_restore();
    service.finish(app.write_pending());
    result?;
    Ok(restored?)
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    service: &Service,
    app: &mut App,
    signals: &mut Signals,
) -> io::Result<()> {
    while signals.pending().next().is_none() {
        for update in service.updates.try_iter() {
            app.update(update, &service.actions);
        }
        let area = terminal.draw(|frame| view::draw(frame, app))?.area;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
            && !app.key(
                key,
                view::controls_visible(area) && view::controls_visible(terminal.size()?.into()),
                &service.actions,
            )
        {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Instant};

    use super::*;
    use crate::broker::ProxyStatusResponse;
    use abyss_sdk::broker::TrafficSnapshot;

    fn sample(pid: u32) -> Update {
        Update::Sample(Ok(Some(Sample {
            received: Instant::now(),
            status: ProxyStatusResponse {
                lifecycle: ProxyLifecycle::Running,
                process_id: pid,
                mode: Some(crate::broker::ProxyMode::Explicit),
                ingresses: Vec::new(),
                listen_addr: None,
                socket_path: None,
            },
            traffic: TrafficSnapshot {
                sampled_at_unix_ms: 1,
                upload_bytes_per_second: 0,
                download_bytes_per_second: 0,
                total_upload_bytes: 0,
                total_download_bytes: 0,
                observed_agents: None,
                active_flows: Vec::new(),
            },
        })))
    }

    #[test]
    fn navigation_cycles_through_the_numbered_pages() {
        let successors = Page::ALL.into_iter().cycle().skip(1);
        for (page, next) in Page::ALL.into_iter().zip(successors) {
            assert!(page.next(false) == next);
            assert!(next.next(true) == page);
        }
        assert!(App::numbered_page('1') == Some(Page::Home));
        assert!(App::numbered_page('2') == Some(Page::Routes));
        assert!(App::numbered_page('3') == Some(Page::Settings));
        assert!(App::numbered_page('4') == Some(Page::Connectors));
        assert!(App::numbered_page('5').is_none());
    }

    #[test]
    fn stale_sample_keeps_catalog_draft_until_submission_succeeds() {
        let (actions, inbox) = mpsc::channel();
        let mut app = App::default();
        app.update(sample(41), &actions);
        app.page = Page::Routes;
        app.input = Some(Input::Catalog("catalog.json".into()));
        app.sample.as_mut().unwrap().received -= Duration::from_secs(6);
        app.edit(KeyCode::Enter, &actions);
        assert!(matches!(&app.input, Some(Input::Catalog(path)) if path == "catalog.json"));
        assert!(inbox.try_recv().is_err());
        app.update(sample(41), &actions);
        app.edit(KeyCode::Enter, &actions);
        assert!(app.write_pending());
        assert!(matches!(
            inbox.try_recv(),
            Ok((41, Action::Routes(ModelRouteCommand::ImportFile { file }))) if file.to_str() == Some("catalog.json")
        ));
        // The broker goes away after dispatch but before the worker replies.
        app.update(Update::Sample(Ok(None)), &actions);
        app.update(
            Update::Reply(Err(CliError::InvalidConfiguration("offline".into()))),
            &actions,
        );
        app.update(sample(42), &actions);
        assert!(matches!(
            inbox.try_recv(),
            Ok((42, Action::Routes(ModelRouteCommand::State)))
        ));
        app.update(
            Update::Reply(Ok(Reply::Routes(routes::Routes::default()))),
            &actions,
        );
        assert!(matches!(&app.input, Some(Input::Catalog(path)) if path == "catalog.json"));
        app.edit(KeyCode::Enter, &actions);
        app.update(
            Update::Reply(Ok(Reply::Routes(routes::Routes::default()))),
            &actions,
        );
        assert!(app.input.is_none());
    }

    #[test]
    fn stale_page_load_is_retried_on_the_next_fresh_sample() {
        let (actions, inbox) = mpsc::channel();
        let mut app = App::default();
        app.update(sample(41), &actions);
        app.sample.as_mut().unwrap().received -= Duration::from_secs(6);
        app.key(KeyEvent::from(KeyCode::Char('3')), true, &actions);
        assert!(inbox.try_recv().is_err());
        app.update(sample(41), &actions);
        assert!(matches!(inbox.try_recv(), Ok((41, Action::Settings))));
    }

    #[test]
    fn refreshing_a_shorter_settings_list_keeps_the_highlight_actionable() {
        let (actions, inbox) = mpsc::channel();
        let mut app = App {
            page: Page::Settings,
            ..App::default()
        };
        app.update(sample(41), &actions);
        let _read = inbox.recv().unwrap();
        app.row = 2;
        let rows = vec![(Setting::Capture, Toggle::On)].into_boxed_slice();
        app.update(
            Update::Reply(Ok(Reply::Settings { rows, notice: None })),
            &actions,
        );
        app.activate(&actions);
        assert!(matches!(
            inbox.try_recv(),
            Ok((41, Action::Set(Setting::Capture, false)))
        ));
    }

    #[test]
    fn restart_discards_pending_reply_and_loads_visible_page_again() {
        let mut app = App {
            page: Page::Settings,
            ..App::default()
        };
        let (actions, inbox) = mpsc::channel();
        app.update(sample(41), &actions);
        assert!(matches!(inbox.try_recv(), Ok((41, Action::Settings))));
        app.update(sample(42), &actions);
        assert!(inbox.try_recv().is_err());
        let stale = vec![(Setting::Capture, Toggle::On)].into_boxed_slice();
        app.update(
            Update::Reply(Ok(Reply::Settings {
                rows: stale,
                notice: None,
            })),
            &actions,
        );
        assert!(app.settings.is_empty());
        assert!(matches!(inbox.try_recv(), Ok((42, Action::Settings))));
    }
}
