/* SPDX-License-Identifier: MIT */
//! Live bench dashboard for `jig-libafl fuzz --tui`.
//!
//! Workers only bump atomics. This module redraws on the coordinator thread
//! and restores the terminal on the way out, including after a panic.

mod draw;
mod faults;
mod model;

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

pub(crate) use faults::FaultTable;
pub(crate) use model::{Sample, TargetMeta};

pub(crate) const MAX_CORES: usize = 64;
const TICK: Duration = Duration::from_millis(125);

static ALT_SCREEN: AtomicBool = AtomicBool::new(false);

pub(crate) struct TermGuard {
    active: bool,
}

impl TermGuard {
    pub(crate) fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        if let Err(err) = execute!(io::stdout(), EnterAlternateScreen, Hide) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            previous(info);
        }));
        ALT_SCREEN.store(true, Ordering::SeqCst);
        Ok(Self { active: true })
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        if self.active {
            restore_terminal();
            let _ = std::panic::take_hook();
        }
    }
}

fn restore_terminal() {
    if !ALT_SCREEN.swap(false, Ordering::SeqCst) {
        return;
    }
    let _ = disable_raw_mode();
    let mut out = io::stdout();
    let _ = execute!(out, LeaveAlternateScreen, Show);
    let _ = out.flush();
}

/// Redraw from `poll` until the campaign sets `halted`. `request_stop` asks
/// every worker to finish the current execution and return.
pub(crate) fn session(
    meta: &TargetMeta,
    mut poll: impl FnMut() -> Sample,
    mut request_stop: impl FnMut(),
) -> io::Result<()> {
    let mut dash = model::Dashboard::new(meta.clone());
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut sample = poll();
    dash.ingest(&sample);
    terminal.draw(|frame| draw::draw(frame, &dash.view()))?;
    if sample.halted {
        return Ok(());
    }
    loop {
        let keys = poll_keys()?;
        if keys.quit {
            request_stop();
        }
        if keys.pause {
            dash.pause_toggle();
        }
        if keys.detail {
            dash.toggle_detail();
        }
        if keys.focus {
            dash.cycle_focus();
        }
        sample = poll();
        dash.ingest(&sample);
        let redraw = !dash.paused() || keys.dirty() || sample.halted;
        if redraw {
            terminal.draw(|frame| draw::draw(frame, &dash.view()))?;
        }
        if sample.halted {
            break;
        }
    }
    Ok(())
}

struct Keys {
    quit: bool,
    pause: bool,
    detail: bool,
    focus: bool,
    resize: bool,
}

impl Keys {
    fn dirty(&self) -> bool {
        self.quit || self.pause || self.detail || self.focus || self.resize
    }
}

fn poll_keys() -> io::Result<Keys> {
    let mut keys = Keys {
        quit: false,
        pause: false,
        detail: false,
        focus: false,
        resize: false,
    };
    if !event::poll(TICK)? {
        return Ok(keys);
    }
    loop {
        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press && quit_key(key) => keys.quit = true,
            Event::Key(key) if key.kind == KeyEventKind::Press && is_char(key, 'p') => {
                keys.pause = true
            }
            Event::Key(key) if key.kind == KeyEventKind::Press && is_char(key, 'd') => {
                keys.detail = true
            }
            Event::Key(key) if key.kind == KeyEventKind::Press && key.code == KeyCode::Tab => {
                keys.focus = true
            }
            Event::Resize(_, _) => keys.resize = true,
            _ => {}
        }
        if !event::poll(Duration::ZERO)? {
            break;
        }
    }
    Ok(keys)
}

fn quit_key(key: KeyEvent) -> bool {
    match key.code {
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => true,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => true,
        _ => false,
    }
}

fn is_char(key: KeyEvent, want: char) -> bool {
    match key.code {
        KeyCode::Char(ch) => ch.eq_ignore_ascii_case(&want),
        _ => false,
    }
}
