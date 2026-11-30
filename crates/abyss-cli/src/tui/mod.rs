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

use crate::{
    broker::ProxyLifecycle, error::CliError, model_route::ModelRouteCommand, paths::CliPaths,
};
use routes::{Picker, Routes};
use service::{Action, Reply, Sample, Service, Update};
use settings::Setting;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Home,
    Traffic,
    Routes,
    Settings,
}

impl Page {
    const ALL: [Self; 4] = [Self::Home, Self::Traffic, Self::Routes, Self::Settings];

    const fn next(self, reverse: bool) -> Self {
        match (self, reverse) {
            (Self::Home, false) | (Self::Routes, true) => Self::Traffic,
            (Self::Traffic, false) | (Self::Settings, true) => Self::Routes,
            (Self::Routes, false) | (Self::Home, true) => Self::Settings,
            (Self::Settings, false) | (Self::Traffic, true) => Self::Home,
        }
    }
}

enum Input {
    Catalog(String),
    Model(String),
}

#[derive(Default)]
struct App {
    page: Page,
    sample: Option<Sample>,
    connection: Option<String>,
    history: VecDeque<(u64, u64)>,
    routes: Option<Routes>,
    picker: Picker,
    settings: Box<[(Setting, bool)]>,
    row: usize,
    busy: bool,
    message: Option<String>,
    input: Option<Input>,
}

impl App {
    fn update(&mut self, update: Update, service: &Service) {
        match update {
            Update::Sample(result) => {
                let previous_pid = self.sample.as_ref().map(|s| s.status.process_id);
                self.sample(result);
                let pid = self.sample.as_ref().map(|s| s.status.process_id);
                if pid != previous_pid {
                    self.settings = Box::default();
                    self.routes = None;
                    self.picker = Picker::Harness;
                    self.input = None;
                    self.row = 0;
                    if pid.is_some() && !self.busy {
                        self.refresh(service);
                    }
                }
            }
            Update::Reply(result) => {
                self.busy = false;
                match result {
                    Ok(Reply::Settings(rows)) => self.settings = rows,
                    Ok(Reply::Routes(routes)) => {
                        self.routes = Some(routes);
                        self.picker = Picker::Harness;
                        self.row = 0;
                    }
                    Ok(Reply::Models(items)) => {
                        if let Picker::Model { models, .. } = &mut self.picker {
                            *models = items;
                        }
                    }
                    Err(error) => self.message = Some(error.to_string()),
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

    fn status(&self) -> &'static str {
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

    fn refresh(&mut self, service: &Service) {
        match self.page {
            Page::Routes => self.submit(Action::Routes(ModelRouteCommand::State), service),
            Page::Settings => self.submit(Action::Settings, service),
            _ => {}
        }
    }

    fn submit(&mut self, action: Action, service: &Service) {
        self.message = None;
        if service.actions.send(action).is_ok() {
            self.busy = true;
        } else {
            self.message = Some("Control worker unavailable".into());
        }
    }

    fn count(&self) -> usize {
        match self.page {
            Page::Routes => self
                .routes
                .as_ref()
                .map_or(0, |routes| self.picker.rows(routes).len()),
            Page::Settings => self.settings.len(),
            Page::Traffic => self.live().map_or(0, |s| s.traffic.active_flows.len()),
            Page::Home => self
                .live()
                .and_then(|s| s.traffic.observed_agents.as_deref())
                .map_or(0, <[String]>::len),
        }
    }

    fn activate(&mut self, service: &Service) {
        match self.page {
            Page::Settings => {
                if let Some((setting, enabled)) = self.settings.get(self.row) {
                    self.submit(Action::Set(setting.clone(), !enabled), service);
                }
            }
            Page::Routes => {
                if let Some(routes) = &self.routes {
                    let command = self.picker.choose(routes, self.row);
                    self.row = 0;
                    if let Some(command) = command {
                        self.submit(Action::Routes(command), service);
                    }
                }
            }
            _ => {}
        }
    }

    fn edit(&mut self, key: KeyCode, service: &Service) {
        if key == KeyCode::Esc {
            self.input = None;
            return;
        }
        let Some(input) = &mut self.input else {
            return;
        };
        let (Input::Model(text) | Input::Catalog(text)) = input;
        match key {
            KeyCode::Char(c) if !c.is_control() => text.push(c),
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Enter if !text.trim().is_empty() => {
                let command = match self.input.take() {
                    Some(Input::Catalog(path)) => {
                        Some(ModelRouteCommand::ImportFile { file: path.into() })
                    }
                    Some(Input::Model(model)) => self.picker.selection(model),
                    None => None,
                };
                if let Some(command) = command {
                    self.submit(Action::Routes(command), service);
                }
            }
            _ => {}
        }
    }

    fn key(&mut self, key: KeyEvent, service: &Service) -> bool {
        if key.kind != KeyEventKind::Press {
            return true;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return false;
        }
        if self.input.is_some() {
            self.edit(key.code, service);
            return true;
        }
        if key.code == KeyCode::Char('q') {
            return false;
        }
        if self.busy {
            return true;
        }
        let target = match key.code {
            KeyCode::Tab | KeyCode::Right => Some(self.page.next(false)),
            KeyCode::BackTab | KeyCode::Left => Some(self.page.next(true)),
            KeyCode::Char(c @ '1'..='4') => Self::numbered_page(c),
            _ => None,
        };
        if let Some(page) = target {
            self.page = page;
            self.row = 0;
            self.message = None;
            self.refresh(service);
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
            KeyCode::Char('r') => self.refresh(service),
            KeyCode::Enter | KeyCode::Char(' ') => self.activate(service),
            KeyCode::Esc if self.page == Page::Routes => {
                self.picker.back();
                self.row = 0;
                self.message = None;
            }
            KeyCode::Char('i') if self.page == Page::Routes => {
                self.input = Some(Input::Catalog(String::new()));
            }
            KeyCode::Char('m')
                if self.page == Page::Routes && matches!(self.picker, Picker::Model { .. }) =>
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
    let mut terminal = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
    let service = Service::start(paths);
    let result = event_loop(&mut terminal, &service);
    let restored = ratatui::try_restore();
    service.finish();
    result?;
    Ok(restored?)
}

fn event_loop(terminal: &mut DefaultTerminal, service: &Service) -> io::Result<()> {
    let mut app = App::default();
    loop {
        for update in service.updates.try_iter() {
            app.update(update, service);
        }
        terminal.draw(|frame| view::draw(frame, &app))?;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
            && !app.key(key, service)
        {
            return Ok(());
        }
    }
}
