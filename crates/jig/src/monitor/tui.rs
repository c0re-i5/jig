/* SPDX-License-Identifier: MIT */
//! Full-screen campaign dashboard. Redraws on a timer and on resize.
//! `q` and Ctrl-C leave the alternate screen.

use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Sparkline, Table};
use ratatui::Frame;
use ratatui::Terminal;

use super::report::{fmt_count, fmt_duration, fmt_rate};
use super::stats::{
    display_rate, load_campaign, shared_banner, shared_version, Campaign, Thresholds, WorkerState,
    WorkerView,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColKind {
    Name,
    State,
    Execs,
    Rate,
    Cov,
    Find,
    Pending,
    Crashes,
    Hangs,
    Cycles,
}

pub struct Dashboard<'a> {
    pub campaign: &'a Campaign,
    pub output_dir: &'a str,
    pub interval: Duration,
    pub thresholds: Thresholds,
    pub exec_history: &'a [u64],
    pub coverage_history: &'a [u64],
    pub error: Option<&'a str>,
}

pub fn run(dir: &Path, thresholds: Thresholds, interval: Duration) -> io::Result<()> {
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("output directory not found: {}", dir.display()),
        ));
    }
    if !io::IsTerminal::is_terminal(&io::stdout()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "stdout is not a terminal; pass --once for a snapshot",
        ));
    }

    let mut campaign = load_campaign(dir, thresholds)
        .unwrap_or_else(|_| Campaign::empty(super::stats::unix_now()));
    let mut exec_history = Vec::new();
    let mut coverage_history = Vec::new();
    record(&campaign, &mut exec_history, &mut coverage_history);
    let mut load_error = None;

    enable_raw_mode()?;
    let _guard = RestoreTerminal;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut next = Instant::now();
    let dir_label = dir.display().to_string();

    loop {
        let error_text = load_error.clone();
        terminal.draw(|frame| {
            let dash = Dashboard {
                campaign: &campaign,
                output_dir: &dir_label,
                interval,
                thresholds,
                exec_history: &exec_history,
                coverage_history: &coverage_history,
                error: error_text.as_deref(),
            };
            draw(frame, &dash);
        })?;

        let timeout = next.saturating_duration_since(Instant::now());
        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(key) if is_quit(key) => break,
                Event::Resize(_, _) => continue,
                _ => continue,
            }
        }

        match load_campaign(dir, thresholds) {
            Ok(next_campaign) => {
                campaign = next_campaign;
                record(&campaign, &mut exec_history, &mut coverage_history);
                load_error = None;
            }
            Err(err) => load_error = Some(err.to_string()),
        }
        next = Instant::now() + interval;
    }

    // RestoreTerminal drops after this, but flush the screen first so the
    // shell prompt is not drawn over the last frame.
    terminal.show_cursor()?;
    Ok(())
}

fn record(campaign: &Campaign, exec_history: &mut Vec<u64>, coverage_history: &mut Vec<u64>) {
    let rate = if campaign.current_execs_per_sec.is_finite() {
        campaign.current_execs_per_sec.round().max(0.0) as u64
    } else {
        0
    };
    let cov = if campaign.bitmap_cvg.is_finite() {
        (campaign.bitmap_cvg * 100.0).round().max(0.0) as u64
    } else {
        0
    };
    push_capped(exec_history, rate);
    push_capped(coverage_history, cov);
}

fn push_capped(history: &mut Vec<u64>, value: u64) {
    history.push(value);
    if history.len() > 120 {
        let extra = history.len() - 120;
        history.drain(0..extra);
    }
}

struct RestoreTerminal;

impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen);
        let _ = out.flush();
    }
}

fn is_quit(key: KeyEvent) -> bool {
    if key.kind != KeyEventKind::Press {
        return false;
    }
    match key.code {
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => true,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => true,
        _ => false,
    }
}

pub fn draw(frame: &mut Frame, dash: &Dashboard) {
    let area = frame.area();
    if area.width < 20 || area.height < 6 {
        frame.render_widget(Paragraph::new("too small"), area);
        return;
    }
    let sparks = area.height >= 18 && area.width >= 48 && !dash.exec_history.is_empty();
    let header_h = if sparks { 9 } else { 6 };
    let chunks = Layout::vertical([
        Constraint::Length(header_h.min(area.height.saturating_sub(2))),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .split(area);
    draw_header(frame, chunks[0], dash, sparks);
    draw_workers(frame, chunks[1], dash);
    draw_footer(frame, chunks[2], dash);
}

fn draw_header(frame: &mut Frame, area: Rect, dash: &Dashboard, sparks: bool) {
    let title = header_title(dash);
    let block = Block::bordered()
        .title(title)
        .style(Style::new().fg(Color::Cyan));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let summary_h = if sparks {
        inner.height.saturating_sub(2)
    } else {
        inner.height
    };
    let parts =
        Layout::vertical([Constraint::Length(summary_h.max(1)), Constraint::Min(0)]).split(inner);
    frame.render_widget(Paragraph::new(summary_lines(dash)), parts[0]);
    if sparks && parts.len() > 1 && parts[1].height > 0 && parts[1].width > 4 {
        let cols = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(parts[1]);
        let exec = Sparkline::default()
            .data(dash.exec_history)
            .style(Style::new().fg(Color::Green))
            .block(Block::new().title(" exec/s "));
        let cov = Sparkline::default()
            .data(dash.coverage_history)
            .style(Style::new().fg(Color::Cyan))
            .block(Block::new().title(" coverage "));
        frame.render_widget(exec, cols[0]);
        frame.render_widget(cov, cols[1]);
    }
}

fn header_title(dash: &Dashboard) -> String {
    let version = match shared_version(dash.campaign) {
        Some(version) => format!("AFL++ {version}"),
        None if dash.campaign.workers.is_empty() => "AFL++".to_string(),
        None => "AFL++ mixed".to_string(),
    };
    let banner = shared_banner(dash.campaign).unwrap_or("");
    if banner.is_empty() {
        format!(" jig monitor  {}  {version} ", dash.output_dir)
    } else {
        format!(" jig monitor  {}  {banner}  {version} ", dash.output_dir)
    }
}

fn summary_lines(dash: &Dashboard) -> Vec<Line<'static>> {
    let campaign = dash.campaign;
    let mut lines = vec![
        Line::from(vec![
            Span::raw("workers "),
            Span::styled(
                campaign.workers.len().to_string(),
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Span::raw("   alive "),
            Span::styled(campaign.alive.to_string(), Style::new().fg(Color::Green)),
            Span::raw("   stalled "),
            Span::styled(campaign.stalled.to_string(), Style::new().fg(Color::Yellow)),
            Span::raw("   dead "),
            Span::styled(campaign.dead.to_string(), Style::new().fg(Color::Red)),
            Span::raw("   starting "),
            Span::styled(campaign.starting.to_string(), Style::new().fg(Color::Cyan)),
        ]),
        Line::from(vec![
            Span::raw("execs "),
            Span::styled(
                fmt_count(campaign.execs),
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Span::raw("   cumulative "),
            Span::styled(
                format!("{}/s", fmt_rate(campaign.cumulative_execs_per_sec)),
                Style::new().fg(Color::Green),
            ),
            Span::raw("   current "),
            Span::styled(
                format!("{}/s", fmt_rate(campaign.current_execs_per_sec)),
                Style::new().fg(Color::Green),
            ),
            Span::raw("   avg worker "),
            Span::raw(format!("{}/s", fmt_rate(campaign.average_execs_per_sec))),
        ]),
        Line::from(vec![
            Span::raw("coverage "),
            Span::styled(
                format!("{:.2}%", campaign.bitmap_cvg),
                Style::new().fg(Color::Cyan),
            ),
            Span::raw("   pending "),
            Span::raw(campaign.pending_total.to_string()),
            Span::raw(" (favs "),
            Span::raw(campaign.pending_favs.to_string()),
            Span::raw(")   crashes "),
            Span::styled(
                campaign.crashes.to_string(),
                if campaign.crashes > 0 {
                    Style::new().fg(Color::Red).add_modifier(Modifier::BOLD)
                } else {
                    Style::new()
                },
            ),
            Span::raw("   hangs "),
            Span::styled(
                campaign.hangs.to_string(),
                if campaign.hangs > 0 {
                    Style::new().fg(Color::Yellow)
                } else {
                    Style::new()
                },
            ),
        ]),
        Line::from(format!(
            "uptime {}   since find {}   longest dry {}   cycles {}",
            fmt_duration(campaign.uptime_secs),
            fmt_duration(campaign.time_wo_finds_secs),
            fmt_duration(campaign.longest_wo_finds_secs),
            fmt_count(campaign.cycles_done),
        )),
    ];
    if let Some(err) = dash.error {
        lines.push(Line::from(Span::styled(
            format!("read error: {err}"),
            Style::new().fg(Color::Red),
        )));
    } else if campaign.workers.is_empty() {
        lines.push(Line::from("waiting for fuzzer_stats"));
    }
    lines
}

fn draw_workers(frame: &mut Frame, area: Rect, dash: &Dashboard) {
    let cols = visible_columns(area.width);
    let header = Row::new(cols.iter().map(|col| col_header(*col)).collect::<Vec<_>>())
        .style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let rows = dash
        .campaign
        .workers
        .iter()
        .map(|worker| worker_row(worker, &cols));
    let widths: Vec<Constraint> = cols
        .iter()
        .map(|col| {
            let width = col_width(*col, area.width);
            if *col == ColKind::Name {
                Constraint::Min(width)
            } else {
                Constraint::Length(width)
            }
        })
        .collect();
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .block(Block::bordered().title(" workers "));
    frame.render_widget(table, area);
}

fn worker_row(worker: &WorkerView, cols: &[ColKind]) -> Row<'static> {
    let row_style = match worker.state {
        WorkerState::Dead => Style::new().fg(Color::Red),
        WorkerState::Stalled => Style::new().fg(Color::Yellow),
        _ => Style::new(),
    };
    let cells = cols.iter().map(|col| {
        let text = col_text(*col, worker);
        let mut cell = Cell::from(text);
        if *col == ColKind::State {
            cell = cell.style(state_style(worker.state));
        } else if *col == ColKind::Crashes && worker.crashes > 0 {
            cell = cell.style(Style::new().fg(Color::Red).add_modifier(Modifier::BOLD));
        }
        cell
    });
    Row::new(cells.collect::<Vec<_>>()).style(row_style)
}

fn state_style(state: WorkerState) -> Style {
    match state {
        WorkerState::Alive => Style::new().fg(Color::Green),
        WorkerState::Stalled => Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        WorkerState::Dead => Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        WorkerState::Starting => Style::new().fg(Color::Cyan),
    }
}

fn draw_footer(frame: &mut Frame, area: Rect, dash: &Dashboard) {
    let age = match dash.campaign.stats_age_secs {
        Some(secs) => format!("stats {}", fmt_duration(secs)),
        None => "stats n/a".to_string(),
    };
    let text = format!(
        " q / ctrl-c quit    refresh {}    dead > {}    stall > {}    {age} ",
        fmt_refresh(dash.interval),
        fmt_duration(dash.thresholds.dead_after),
        fmt_duration(dash.thresholds.stall_after),
    );
    frame.render_widget(
        Paragraph::new(text).style(Style::new().fg(Color::DarkGray)),
        area,
    );
}

pub(crate) fn visible_columns(width: u16) -> Vec<ColKind> {
    // Borders plus the gap ratatui leaves between columns.
    let mut cols = vec![ColKind::Name, ColKind::State, ColKind::Execs, ColKind::Rate];
    let mut used =
        cols.iter().map(|col| col_width(*col, width)).sum::<u16>() + cols.len() as u16 + 1;
    for col in [
        ColKind::Cov,
        ColKind::Find,
        ColKind::Pending,
        ColKind::Crashes,
        ColKind::Hangs,
        ColKind::Cycles,
    ] {
        let need = col_width(col, width).saturating_add(1);
        if used.saturating_add(need) > width {
            break;
        }
        cols.push(col);
        used = used.saturating_add(need);
    }
    cols
}

fn col_width(col: ColKind, width: u16) -> u16 {
    match col {
        ColKind::Name => {
            if width < 60 {
                10
            } else {
                14
            }
        }
        ColKind::State => 8,
        ColKind::Execs => 8,
        ColKind::Rate => 8,
        ColKind::Cov => 7,
        ColKind::Find => 8,
        ColKind::Pending => 9,
        ColKind::Crashes => 6,
        ColKind::Hangs => 5,
        ColKind::Cycles => 6,
    }
}

fn col_header(col: ColKind) -> &'static str {
    match col {
        ColKind::Name => "worker",
        ColKind::State => "state",
        ColKind::Execs => "execs",
        ColKind::Rate => "exec/s",
        ColKind::Cov => "cov%",
        ColKind::Find => "find",
        ColKind::Pending => "fav/pend",
        ColKind::Crashes => "crash",
        ColKind::Hangs => "hang",
        ColKind::Cycles => "cycles",
    }
}

fn col_text(col: ColKind, worker: &WorkerView) -> String {
    match col {
        ColKind::Name => worker.name.clone(),
        ColKind::State => worker.state.label().to_string(),
        ColKind::Execs => fmt_count(worker.execs),
        ColKind::Rate => fmt_rate(display_rate(worker)),
        ColKind::Cov => worker
            .bitmap_cvg
            .map(|pct| format!("{pct:.2}"))
            .unwrap_or_else(|| "-".to_string()),
        ColKind::Find => match worker.last_find_age {
            Some(age) => fmt_duration(age),
            None => "never".to_string(),
        },
        ColKind::Pending => format!("{}/{}", worker.pending_favs, worker.pending_total),
        ColKind::Crashes => worker.crashes.to_string(),
        ColKind::Hangs => worker.hangs.to_string(),
        ColKind::Cycles => worker.cycles_done.to_string(),
    }
}

fn fmt_refresh(interval: Duration) -> String {
    let ms = interval.as_millis();
    if ms >= 1000 && ms.is_multiple_of(1000) {
        fmt_duration((ms / 1000) as u64)
    } else if ms > 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::stats::{Campaign, StatsClock, WorkerState, WorkerView};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;

    fn worker(name: &str, state: WorkerState, crashes: u64) -> WorkerView {
        WorkerView {
            name: name.to_string(),
            state,
            execs: 1000,
            execs_per_sec: 10.0,
            execs_ps_last_min: Some(12.0),
            bitmap_cvg: Some(18.5),
            pending_favs: 1,
            pending_total: 4,
            crashes,
            hangs: 0,
            last_find_age: Some(90),
            dry_secs: 90,
            cycles_done: 3,
            cycles_wo_finds: 1,
            run_time: 100,
            version: "++4.21c".to_string(),
            banner: "fuzz-crash".to_string(),
        }
    }

    fn campaign() -> Campaign {
        let mut campaign = Campaign::empty(1_700_000_000);
        campaign.clock = StatsClock::Unix;
        campaign.workers = vec![
            worker("main", WorkerState::Alive, 2),
            worker("s01", WorkerState::Stalled, 0),
            worker("s02", WorkerState::Dead, 0),
        ];
        campaign.alive = 1;
        campaign.stalled = 1;
        campaign.dead = 1;
        campaign.execs = 3000;
        campaign.cumulative_execs_per_sec = 30.0;
        campaign.current_execs_per_sec = 12.0;
        campaign.average_execs_per_sec = 10.0;
        campaign.bitmap_cvg = 18.5;
        campaign.pending_favs = 3;
        campaign.pending_total = 12;
        campaign.crashes = 2;
        campaign.uptime_secs = 100;
        campaign.time_wo_finds_secs = 90;
        campaign.longest_wo_finds_secs = 400;
        campaign.cycles_done = 9;
        campaign.stats_age_secs = Some(12);
        campaign
    }

    fn render(width: u16, height: u16, campaign: &Campaign) -> Buffer {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        let exec_history = [10_u64, 12, 11, 14];
        let coverage_history = [1000_u64, 1100, 1200, 1850];
        terminal
            .draw(|frame| {
                draw(
                    frame,
                    &Dashboard {
                        campaign,
                        output_dir: "afl-out-seeded",
                        interval: Duration::from_secs(1),
                        thresholds: Thresholds {
                            dead_after: 180,
                            stall_after: 1200,
                        },
                        exec_history: &exec_history,
                        coverage_history: &coverage_history,
                        error: None,
                    },
                );
            })
            .unwrap();
        terminal.backend().buffer().clone()
    }

    fn text_of(buf: &Buffer) -> String {
        let mut lines = Vec::new();
        for y in 0..buf.area.height {
            let mut line = String::new();
            for x in 0..buf.area.width {
                line.push_str(buf[(x, y)].symbol());
            }
            lines.push(line);
        }
        lines.join("\n")
    }

    #[test]
    fn narrow_terminal_drops_later_columns() {
        let wide = visible_columns(110);
        assert!(wide.contains(&ColKind::Cycles), "{wide:?}");
        assert!(wide.contains(&ColKind::Hangs), "{wide:?}");
        let medium = visible_columns(70);
        assert!(medium.contains(&ColKind::Find), "{medium:?}");
        assert!(!medium.contains(&ColKind::Cycles), "{medium:?}");
        let narrow = visible_columns(40);
        assert!(narrow.contains(&ColKind::Name));
        assert!(narrow.contains(&ColKind::State));
        assert!(!narrow.contains(&ColKind::Cycles));
        assert!(!narrow.contains(&ColKind::Hangs));
    }

    #[test]
    fn dashboard_names_workers_and_colors_dead_and_stalled() {
        let campaign = campaign();
        let buf = render(100, 28, &campaign);
        let text = text_of(&buf);
        assert!(text.contains("jig monitor"), "{text}");
        assert!(text.contains("afl-out-seeded"), "{text}");
        assert!(text.contains("main"), "{text}");
        assert!(text.contains("stalled"), "{text}");
        assert!(text.contains("dead"), "{text}");
        assert!(text.contains("q / ctrl-c quit"), "{text}");
        assert!(text.contains("exec/s"), "{text}");

        let stalled_y = (0..buf.area.height)
            .find(|y| text_of_row(&buf, *y).contains("s01"))
            .expect("s01 row");
        assert!(
            row_has_fg(&buf, stalled_y, Color::Yellow),
            "stalled row should be yellow:\n{}",
            text_of_row(&buf, stalled_y)
        );
        let dead_y = (0..buf.area.height)
            .find(|y| text_of_row(&buf, *y).contains("s02"))
            .expect("s02 row");
        assert!(
            row_has_fg(&buf, dead_y, Color::Red),
            "dead row should be red:\n{}",
            text_of_row(&buf, dead_y)
        );
    }

    #[test]
    fn tiny_terminal_does_not_panic() {
        let campaign = campaign();
        let buf = render(16, 4, &campaign);
        let text = text_of(&buf);
        assert!(text.contains("too small"), "{text}");
        let _ = render(40, 10, &campaign);
        let _ = render(80, 16, &campaign);
    }

    fn text_of_row(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
    }

    fn row_has_fg(buf: &Buffer, y: u16, color: Color) -> bool {
        (0..buf.area.width).any(|x| buf[(x, y)].style().fg == Some(color))
    }
}
