//! Fixed-palette, responsive terminal views for live endpoint state.

use super::{App, Input, Page, Picker};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Margin, Rect},
    style::{Color, Style, Stylize as _},
    text::{Line, Span},
    widgets::{Block, BorderType, List, ListItem, ListState, Paragraph, Sparkline, Wrap},
};

// Opaque terminal equivalents of the Abyss homepage's dark surfaces and accents.
const BG: Color = Color::Rgb(8, 5, 15);
const PANEL: Color = Color::Rgb(13, 8, 23);
const EDGE: Color = Color::Rgb(71, 66, 88);
const TEXT: Color = Color::Rgb(255, 255, 255);
const SOFT: Color = Color::Rgb(169, 165, 180);
const ACCENT: Color = Color::Rgb(196, 181, 253);
const HIGHLIGHT: Color = Color::Rgb(240, 171, 252);
const SELECTION: Color = Color::Rgb(33, 16, 63);
const WARNING: Color = Color::Rgb(212, 144, 15);

fn panel(title: &str) -> Block<'_> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(EDGE)
        .style(Style::default().bg(PANEL).fg(TEXT))
        .title(Line::from(format!(" {} ", clean(title))).fg(TEXT).bold())
}

// Terminal labels can include external agent, model and file names.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub(super) const fn controls_visible(area: Rect) -> bool {
    area.width >= 44 && area.height >= 13
}

pub(super) fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    frame.render_widget(Block::new().bg(BG).fg(TEXT), area);
    if !controls_visible(area) {
        frame.render_widget(
            Paragraph::new("Enlarge terminal to 44 × 13")
                .fg(WARNING)
                .wrap(Wrap::default()),
            area,
        );
        return;
    }
    let body = area.inner(Margin::new(1, 0));
    let error = app.notice();
    let notice = u16::from(error.is_some()).saturating_mul(2);
    let [brand, nav, content, message, keys] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Min(4),
        Constraint::Length(notice),
        Constraint::Length(1),
    ])
    .areas(body);
    let [left, right] =
        Layout::horizontal([Constraint::Min(12), Constraint::Length(18)]).areas(brand);
    frame.render_widget(
        Paragraph::new(Line::from(vec!["◢◤ ".fg(ACCENT), "ABYSS".fg(TEXT).bold()])),
        left,
    );
    let status = app.status();
    frame.render_widget(
        Paragraph::new(format!("● {status}"))
            .right_aligned()
            .fg(if status == "Online" { ACCENT } else { WARNING }),
        right,
    );
    let mut tabs = Vec::new();
    for page in Page::ALL {
        let label = match page {
            Page::Home => "Home",
            Page::Routes => "Routes",
            Page::Settings => "Settings",
            Page::Connectors => "Connectors",
        };
        let tab = Span::raw(format!(" {label} "));
        tabs.push(if app.page == page {
            tab.bg(ACCENT).fg(BG).bold()
        } else {
            tab.fg(SOFT)
        });
        tabs.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(tabs)), nav);
    match app.page {
        Page::Connectors => connectors(frame, content, app),
        Page::Home => home(frame, content, app),
        Page::Routes => routes(frame, content, app),
        Page::Settings => {
            list(
                frame,
                content,
                "Capture settings",
                &app.settings,
                app.row,
                if app.pending.is_some() {
                    "Loading…"
                } else {
                    "Settings unavailable"
                },
            );
        }
    }
    if let Some(error) = error {
        frame.render_widget(
            Paragraph::new(clean(error))
                .fg(WARNING)
                .wrap(Wrap::default()),
            message,
        );
    }
    let hints = match (app.page, &app.routes.picker, &app.input) {
        (_, _, Some(_)) if app.write_pending() => "Saving…   Ctrl+C quit",
        (_, _, Some(_)) if app.control_pid().is_none() || app.pending.is_some() => "Esc cancel",
        (_, _, Some(_)) => "Enter save   Esc cancel",
        _ if app.write_pending() => "Saving…   q quit",
        _ if app.pending.is_some() => "Working…   Tab page   q quit",
        (Page::Routes | Page::Settings | Page::Connectors, _, _) if app.control_pid().is_none() => {
            "Tab page   q quit"
        }
        (Page::Connectors, _, _) => "a add   Space toggle   d delete   r refresh",
        (Page::Settings, _, _) => "Tab page   ↑↓ select   Space toggle   r refresh   q quit",
        (Page::Routes, Picker::Model { .. }, _) => "Enter apply   m type model   Esc back   q quit",
        (Page::Routes, Picker::Harness, _) => {
            "Tab page   Enter select   i import   r refresh   q quit"
        }
        (Page::Routes, _, _) => "↑↓ select   Enter choose   Esc back   q quit",
        _ => "Tab page   ↑↓ scroll   q quit",
    };
    frame.render_widget(Paragraph::new(hints).fg(SOFT), keys);
}

fn home(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let sample = app.live();
    let [metrics, rest] = Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).areas(area);
    let [up, down, total] = Layout::horizontal([Constraint::Fill(1); 3]).areas(metrics);
    metric(
        frame,
        up,
        "↑ Upload",
        sample.map(|s| s.traffic.upload_bytes_per_second),
        true,
        ACCENT,
    );
    metric(
        frame,
        down,
        "↓ Download",
        sample.map(|s| s.traffic.download_bytes_per_second),
        true,
        HIGHLIGHT,
    );
    metric(
        frame,
        total,
        "Transferred",
        sample.map(|s| {
            s.traffic
                .total_upload_bytes
                .saturating_add(s.traffic.total_download_bytes)
        }),
        false,
        TEXT,
    );
    let (agents, charts) = if rest.width >= 80 {
        let [a, b] =
            Layout::horizontal([Constraint::Percentage(44), Constraint::Fill(1)]).areas(rest);
        (a, Some(b))
    } else {
        (rest, None)
    };
    let names = sample.and_then(|s| s.traffic.observed_agents.as_deref());
    let rows = names.unwrap_or_default();
    let empty = match (sample, names) {
        (Some(_), None) => "Update broker for Agent activity",
        (Some(_), Some(_)) => "No Agent activity",
        _ => "Awaiting live data",
    };
    list(frame, agents, "Observed agents · 60s", rows, app.row, empty);
    if let Some(charts) = charts {
        graphs(frame, charts, app);
    }
}

fn bytes(n: u64) -> String {
    for (scale, unit) in [
        (1_u64 << 40_u32, "TiB"),
        (1 << 30_u32, "GiB"),
        (1 << 20_u32, "MiB"),
        (1 << 10_u32, "KiB"),
    ] {
        if n >= scale {
            return format!(
                "{}.{:01} {unit}",
                n.div_euclid(scale),
                n.rem_euclid(scale).saturating_mul(10).div_euclid(scale)
            );
        }
    }
    format!("{n} B")
}

fn metric(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    value: Option<u64>,
    rate: bool,
    color: Color,
) {
    let text = value.map_or_else(
        || "—".into(),
        |n| {
            if rate {
                format!("{}/s", bytes(n))
            } else {
                bytes(n)
            }
        },
    );
    frame.render_widget(
        Paragraph::new(format!(" {text}"))
            .fg(color)
            .bold()
            .block(panel(title)),
        area,
    );
}

fn graphs(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let [up, down] = Layout::vertical([Constraint::Fill(1); 2]).areas(area);
    for (area, title, color, upload) in [
        (up, "↑ Upload / s", ACCENT, true),
        (down, "↓ Download / s", HIGHLIGHT, false),
    ] {
        let width = usize::from(area.width.saturating_sub(2));
        let samples: Vec<_> = app
            .history
            .iter()
            .rev()
            .take(width)
            .map(|(u, d)| if upload { *u } else { *d })
            .collect();
        let graph = Sparkline::default()
            .data(samples)
            .direction(ratatui::widgets::RenderDirection::RightToLeft)
            .style(color)
            .block(panel(title));
        frame.render_widget(graph, area);
    }
}

trait ListLabel {
    fn label(&self) -> String;
}

impl ListLabel for String {
    fn label(&self) -> String {
        clean(self)
    }
}

impl ListLabel for (super::Setting, super::Toggle) {
    fn label(&self) -> String {
        format!("{:<22}  {}", clean(self.0.label()), self.1.label())
    }
}

fn list(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    rows: &[impl ListLabel],
    selected: usize,
    empty: &str,
) {
    if rows.is_empty() {
        frame.render_widget(
            Paragraph::new(format!(" {empty}"))
                .fg(SOFT)
                .block(panel(title))
                .wrap(Wrap::default()),
            area,
        );
        return;
    }
    let selected = selected.min(rows.len().saturating_sub(1));
    // Match the height inside the border. Large catalogs only allocate widgets
    // for visible rows when the sampler redraws the page.
    let height = usize::from(area.height.saturating_sub(2));
    let start = selected
        .saturating_add(1)
        .saturating_sub(height)
        .min(rows.len());
    let items = rows
        .iter()
        .skip(start)
        .take(height)
        .map(|row| ListItem::new(row.label()));
    let list = List::new(items)
        .block(panel(title))
        .highlight_symbol("▸ ")
        .highlight_style(Style::default().fg(ACCENT).bg(SELECTION).bold());
    frame.render_stateful_widget(
        list,
        area,
        &mut ListState::default().with_selected(Some(selected.saturating_sub(start))),
    );
}

impl ListLabel for abyss_connector_plugin::ConnectorInfo {
    fn label(&self) -> String {
        format!(
            "{}  {}",
            if self.enabled { "On " } else { "Off" },
            clean(&self.url)
        )
    }
}

fn connectors(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let field = match &app.input {
        Some(Input::ConnectorAuth) => Some((
            "Authentication",
            "[n] No authentication    [o] OAuth".to_owned(),
        )),
        Some(Input::ConnectorUrl(url, _)) => Some(("HTTPS URL", clean(url))),
        _ => None,
    };
    if let Some((title, text)) = field {
        frame.render_widget(Paragraph::new(text).block(panel(title)), area);
    } else {
        list(
            frame,
            area,
            "Connectors",
            &app.connectors,
            app.row,
            "No connectors",
        );
    }
}

fn routes(frame: &mut Frame<'_>, area: Rect, app: &App) {
    if let Some(input) = &app.input {
        let (title, text) = match input {
            Input::Catalog(s) => ("Catalog file", s),
            Input::Model(s) => ("Model ID", s),
            Input::ConnectorAuth | Input::ConnectorUrl(..) => return,
        };
        frame.render_widget(
            Paragraph::new(format!(" {}▏", clean(text)))
                .fg(ACCENT)
                .block(panel(title))
                .wrap(Wrap::default()),
            area,
        );
        return;
    }
    let empty = if app.control_pid().is_none() {
        "Routes unavailable"
    } else if app.pending.is_some() {
        "Loading…"
    } else {
        match app.routes.picker {
            Picker::Harness => "No routes",
            Picker::Credential { .. } => "No configured credentials",
            // Both lists open with a fixed choice (Original model, Follow client),
            // so they always have rows.
            Picker::Provider { .. } | Picker::Model { .. } => "",
        }
    };
    list(
        frame,
        area,
        &app.routes.picker.title(),
        &app.routes.rows,
        app.row,
        empty,
    );
}
