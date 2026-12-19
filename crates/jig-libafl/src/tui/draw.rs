/* SPDX-License-Identifier: MIT */
//! Bench-instrument layout for the LibAFL campaign dashboard.
//!
//! Wide terminals get grouped cards. A standard 80x24 screen keeps the same
//! hierarchy on fewer rows: header, boot, three KPI lines, traces, the core
//! grid, then the crash buckets beside the event feed.

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Cell, Paragraph, Row, Sparkline, Table};
use ratatui::Frame;

use super::model::{
    fmt_age, fmt_clock, fmt_count, fmt_rate, mutator_label, protocol_badge, Focus, Status, View,
    WorkerSnap,
};

const BG: Color = Color::Rgb(8, 10, 12);
const PANEL: Color = Color::Rgb(14, 18, 22);
const AMBER: Color = Color::Rgb(255, 176, 46);
const AMBER_DIM: Color = Color::Rgb(176, 132, 58);
const PHOS: Color = Color::Rgb(80, 255, 150);
const CYAN: Color = Color::Rgb(72, 214, 255);
const CRIMSON: Color = Color::Rgb(255, 78, 96);
const INK: Color = Color::Rgb(220, 214, 196);
const MUTED: Color = Color::Rgb(118, 126, 120);
const GRID: Color = Color::Rgb(48, 62, 60);

pub fn draw(frame: &mut Frame, view: &View) {
    let area = frame.area();
    frame.render_widget(Block::new().style(Style::new().bg(BG).fg(INK)), area);
    if area.width < 40 || area.height < 14 {
        frame.render_widget(
            Paragraph::new("JIG  terminal too small").style(Style::new().fg(AMBER).bg(BG)),
            area,
        );
        return;
    }
    if area.width >= 108 && area.height >= 34 {
        draw_bench(frame, area, view);
    } else {
        draw_compact(frame, area, view);
    }
}

fn draw_bench(frame: &mut Frame, area: Rect, view: &View) {
    let core_rows = estimate_rows(area.width, view.workers.len(), view.detailed);
    let core_h = core_rows.saturating_add(2).clamp(4, 10);
    let heights = allocate(
        area.height,
        &[3, 3, 6, 5, core_h, 8, 1],
        &[1, 1, 4, 3, 4, 4, 1],
        5,
    );
    let rows = Layout::vertical(lengths(&heights)).split(area);
    draw_header(frame, rows[0], view, true);
    draw_boot(frame, rows[1], view, true);
    draw_kpi_cards(frame, rows[2], view);
    draw_sparks(frame, rows[3], view);
    draw_cores(frame, rows[4], view);
    draw_bottom(frame, rows[5], view, true);
    draw_footer(frame, rows[6], view);
}

fn draw_compact(frame: &mut Frame, area: Rect, view: &View) {
    let kpi = if view.detailed { 4 } else { 3 };
    let heights = allocate(
        area.height,
        &[1, 1, kpi, 3, 6, 8, 1],
        &[1, 0, 2, 3, 4, 3, 1],
        5,
    );
    let rows = Layout::vertical(lengths(&heights)).split(area);
    draw_header(frame, rows[0], view, false);
    draw_boot(frame, rows[1], view, false);
    draw_kpi_lines(frame, rows[2], view);
    draw_sparks(frame, rows[3], view);
    draw_cores(frame, rows[4], view);
    draw_bottom(frame, rows[5], view, area.width >= 76);
    draw_footer(frame, rows[6], view);
}

fn draw_header(frame: &mut Frame, area: Rect, view: &View, boxed: bool) {
    if area.height == 0 || area.width == 0 {
        return;
    }
    let line = header_line(
        view,
        area.width.saturating_sub(if boxed { 2 } else { 0 }) as usize,
    );
    let paragraph = Paragraph::new(line).style(Style::new().bg(BG).fg(INK));
    if boxed && area.height >= 3 && area.width >= 4 {
        frame.render_widget(paragraph.block(panel("jig", AMBER, false)), area);
    } else {
        frame.render_widget(paragraph, area);
    }
}

fn draw_boot(frame: &mut Frame, area: Rect, view: &View, boxed: bool) {
    if area.height == 0 || area.width < 4 {
        return;
    }
    let meta = &view.meta;
    let alias = if meta.flash_alias { "on" } else { "off" };
    let cmplog = if meta.cmplog { "on" } else { "off" };
    let dict = if meta.dict_tokens == 0 {
        String::new()
    } else {
        format!("  dict {}", meta.dict_tokens)
    };
    let text = format!(
        "{}  {}  pc {:08x}  alias {alias}  boot {:.1}ms  {} insns  fb {}  slow {}  {}  cmplog {cmplog}{dict}  {}",
        meta.protocol,
        if meta.chip.is_empty() { "cortex-m" } else { meta.chip.as_str() },
        meta.checkpoint_pc,
        meta.boot_ms,
        fmt_count(meta.boot_instructions),
        meta.boot_fallbacks,
        meta.boot_slow,
        if meta.machine.is_empty() { "target" } else { meta.machine.as_str() },
        meta.boot_status,
    );
    let paragraph = Paragraph::new(Line::from(Span::styled(
        text,
        Style::new()
            .fg(AMBER_DIM)
            .bg(if boxed { PANEL } else { BG }),
    )));
    if boxed && area.height >= 3 {
        frame.render_widget(paragraph.block(panel("boot", AMBER_DIM, false)), area);
    } else {
        frame.render_widget(paragraph.style(Style::new().bg(BG)), area);
    }
}

fn draw_kpi_cards(frame: &mut Frame, area: Rect, view: &View) {
    if area.width < 8 || area.height < 3 {
        draw_kpi_lines(frame, area, view);
        return;
    }
    let cols = Layout::horizontal([
        Constraint::Percentage(25),
        Constraint::Percentage(25),
        Constraint::Percentage(25),
        Constraint::Percentage(25),
    ])
    .split(area);
    card(frame, cols[0], "throughput", PHOS, throughput_lines(view));
    card(frame, cols[1], "coverage", CYAN, coverage_lines(view));
    card(
        frame,
        cols[2],
        "faults",
        fault_color(view),
        fault_lines(view),
    );
    card(frame, cols[3], "health", AMBER, health_lines(view));
}

fn draw_kpi_lines(frame: &mut Frame, area: Rect, view: &View) {
    if area.height == 0 {
        return;
    }
    let mut lines = vec![
        spans_line(&throughput_bits(view)),
        spans_line(&coverage_bits(view)),
        spans_line(&fault_bits(view)),
    ];
    if view.detailed {
        lines.push(spans_line(&health_bits(view)));
    }
    frame.render_widget(
        Paragraph::new(lines).style(Style::new().bg(BG).fg(INK)),
        area,
    );
}

fn draw_sparks(frame: &mut Frame, area: Rect, view: &View) {
    if area.width < 8 || area.height < 3 {
        return;
    }
    let cols =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(area);
    spark(
        frame,
        cols[0],
        "exec/s",
        PHOS,
        &view.exec_history,
        view.focus == Focus::Cores,
    );
    spark(frame, cols[1], "edges", CYAN, &view.edge_history, false);
}

fn draw_cores(frame: &mut Frame, area: Rect, view: &View) {
    if area.width < 6 || area.height < 2 {
        return;
    }
    let focused = view.focus == Focus::Cores;
    let balance = match view.balance {
        Some(value) => format!("bal {:.0}%", value * 100.0),
        None => "bal --".to_string(),
    };
    let title = format!("cores {}  {balance}", view.workers.len());
    let block = panel(&title, PHOS, focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    frame.render_widget(worker_paragraph(view, inner.width, inner.height), inner);
}

fn draw_bottom(frame: &mut Frame, area: Rect, view: &View, side_by_side: bool) {
    if area.width < 8 || area.height < 3 {
        return;
    }
    if !side_by_side {
        match view.focus {
            Focus::Events => draw_events(frame, area, view, true),
            Focus::Cores => draw_cores(frame, area, view),
            Focus::Crashes => draw_crashes(frame, area, view, true),
        }
        return;
    }
    let cols =
        Layout::horizontal([Constraint::Percentage(54), Constraint::Percentage(46)]).split(area);
    draw_crashes(frame, cols[0], view, view.focus == Focus::Crashes);
    draw_events(frame, cols[1], view, view.focus == Focus::Events);
}

fn draw_crashes(frame: &mut Frame, area: Rect, view: &View, focused: bool) {
    if area.width < 8 || area.height < 3 {
        return;
    }
    let title = format!("unique crashes {}", view.unique_crashes);
    let block = panel(&title, fault_color(view), focused);
    let inner = block.inner(area);
    let show_lr = inner.width >= 42;
    let show_seen = inner.width >= 52;
    let mut headers = vec!["KIND", "PC", "HITS", "MIN"];
    let mut widths = vec![
        Constraint::Length(14),
        Constraint::Length(8),
        Constraint::Length(5),
        Constraint::Length(5),
    ];
    if show_lr {
        headers.insert(2, "LR");
        widths.insert(2, Constraint::Length(8));
    }
    if show_seen {
        headers.push("SEEN");
        widths.push(Constraint::Length(8));
    }
    let header = Row::new(headers.into_iter().map(Cell::from).collect::<Vec<_>>())
        .style(Style::new().fg(CYAN).add_modifier(Modifier::BOLD));
    let mut rows: Vec<Row> = view
        .buckets
        .iter()
        .map(|bucket| {
            let mut cells = vec![
                Cell::from(trim(&bucket.kind, 14))
                    .style(Style::new().fg(CRIMSON).add_modifier(Modifier::BOLD)),
                Cell::from(format!("{:08x}", bucket.pc)).style(Style::new().fg(INK)),
            ];
            if show_lr {
                cells.push(Cell::from(format!("{:08x}", bucket.lr)).style(Style::new().fg(MUTED)));
            }
            cells.push(Cell::from(fmt_count(bucket.hits)).style(Style::new().fg(CRIMSON)));
            cells.push(Cell::from(fmt_count(bucket.smallest)).style(Style::new().fg(AMBER)));
            if show_seen {
                cells.push(Cell::from(fmt_age(bucket.first_seen)).style(Style::new().fg(MUTED)));
            }
            Row::new(cells)
        })
        .collect();
    if rows.is_empty() {
        rows.push(Row::new(vec![
            Cell::from("quiet").style(Style::new().fg(MUTED))
        ]));
    }
    if view.bucket_overflow > 0 {
        rows.push(Row::new(vec![Cell::from(format!(
            "+{} more",
            view.bucket_overflow
        ))
        .style(Style::new().fg(AMBER))]));
    }
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .block(block)
        .style(Style::new().bg(PANEL).fg(INK));
    frame.render_widget(table, area);
}

fn draw_events(frame: &mut Frame, area: Rect, view: &View, focused: bool) {
    if area.width < 6 || area.height < 3 {
        return;
    }
    let block = panel("event feed", CYAN, focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let room = inner.height as usize;
    let start = view.events.len().saturating_sub(room);
    let mut lines = Vec::new();
    let shown = view.events.len().saturating_sub(start);
    for _ in 0..room.saturating_sub(shown) {
        lines.push(Line::from(""));
    }
    for event in view.events.iter().skip(start) {
        let color = match event.tone {
            super::model::Tone::Fault => CRIMSON,
            super::model::Tone::Cover => CYAN,
            super::model::Tone::Corpus => PHOS,
            super::model::Tone::Info => AMBER,
        };
        lines.push(Line::from(vec![
            Span::styled(fmt_clock(event.at), Style::new().fg(MUTED)),
            Span::raw(" "),
            Span::styled(event.text.clone(), Style::new().fg(color)),
        ]));
    }
    frame.render_widget(
        Paragraph::new(lines).style(Style::new().bg(PANEL).fg(INK)),
        inner,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, view: &View) {
    if area.height == 0 {
        return;
    }
    let hold = if view.paused { "  HOLD" } else { "" };
    let detail = if view.detailed { "detail" } else { "compact" };
    let text = format!(
        " q / ctrl-c stop    p hold    tab focus    d detail    {}  {}{hold} ",
        view.focus.label(),
        detail,
    );
    frame.render_widget(
        Paragraph::new(text).style(Style::new().fg(AMBER_DIM).bg(BG)),
        area,
    );
}

fn card(frame: &mut Frame, area: Rect, title: &str, accent: Color, lines: Vec<Line<'static>>) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel(title, accent, false))
            .style(Style::new().bg(PANEL).fg(INK)),
        area,
    );
}

fn spark(frame: &mut Frame, area: Rect, title: &str, color: Color, data: &[u64], focused: bool) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let fallback = [0u64];
    let series = if data.is_empty() { &fallback[..] } else { data };
    let widget = Sparkline::default()
        .block(panel(title, color, focused))
        .data(series)
        .style(Style::new().fg(color).bg(PANEL));
    frame.render_widget(widget, area);
}

fn worker_paragraph(view: &View, width: u16, height: u16) -> Paragraph<'static> {
    let (cols, _rows, cell) = fit_grid(width, height, view.workers.len());
    let max_rate = view
        .workers
        .iter()
        .map(|worker| worker.exec_per_sec)
        .fold(0.0_f64, f64::max);
    let mut lines = Vec::new();
    if view.workers.is_empty() {
        lines.push(Line::from(Span::styled(
            "no workers".to_string(),
            Style::new().fg(MUTED),
        )));
    }
    let mut index = 0;
    while index < view.workers.len() && lines.len() < height as usize {
        let mut spans = Vec::new();
        for col in 0..cols {
            let slot = index + col;
            if slot >= view.workers.len() {
                break;
            }
            let worker = &view.workers[slot];
            let text = fit(
                &format_worker(worker, cell.saturating_sub(1), view.detailed, max_rate),
                cell.saturating_sub(1),
            );
            let style = if worker.active {
                Style::new().fg(PHOS)
            } else if worker.execs > 0 {
                Style::new().fg(AMBER_DIM)
            } else {
                Style::new().fg(GRID)
            };
            spans.push(Span::styled(text, style));
            spans.push(Span::raw(" "));
        }
        lines.push(Line::from(spans));
        index += cols;
    }
    Paragraph::new(lines).style(Style::new().bg(PANEL))
}

fn format_worker(worker: &WorkerSnap, width: usize, detailed: bool, max_rate: f64) -> String {
    let name = format!("W{:02}", worker.index.min(99));
    let rate = fmt_rate(worker.exec_per_sec);
    if width <= name.len() {
        return name;
    }
    let execs = fmt_count(worker.execs);
    let pulse = if worker.active { "*" } else { "." };
    if detailed && width >= name.len() + rate.len() + execs.len() + 4 {
        let bar_w = width - name.len() - rate.len() - execs.len() - 4;
        if bar_w >= 1 {
            return format!(
                "{name} {}{pulse} {rate} {execs}",
                bar(worker, bar_w, max_rate)
            );
        }
        return format!("{name} {rate} {execs}");
    }
    let chrome = name.len() + rate.len() + 2;
    if width > chrome {
        let bar_w = width - chrome;
        format!(
            "{name} {}{pulse} {rate}",
            bar(worker, bar_w.saturating_sub(1), max_rate)
        )
    } else {
        format!("{name} {rate}")
    }
}

fn bar(worker: &WorkerSnap, width: usize, max_rate: f64) -> String {
    if width == 0 {
        return String::new();
    }
    let share = if max_rate <= 1.0 || worker.exec_per_sec <= 0.0 {
        0.0
    } else {
        (worker.exec_per_sec / max_rate).clamp(0.0, 1.0)
    };
    let filled =
        ((share * width as f64).round() as usize).clamp(if worker.active { 1 } else { 0 }, width);
    let mut out = String::new();
    for index in 0..width {
        if index < filled {
            out.push('#');
        } else {
            out.push('.');
        }
    }
    out
}

fn throughput_lines(view: &View) -> Vec<Line<'static>> {
    vec![
        Line::from(vec![
            dim("exec/s "),
            Span::styled(
                fmt_rate(view.exec_per_sec),
                Style::new().fg(PHOS).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            dim("peak "),
            phos(&fmt_rate(view.peak_exec_per_sec)),
            dim("  avg "),
            ink(&fmt_rate(view.avg_exec_per_sec)),
        ]),
        Line::from(vec![dim("execs "), ink(&fmt_count(view.execs))]),
        Line::from(vec![
            dim("run "),
            ink(&fmt_clock(view.elapsed)),
            dim("  eta "),
            ink(&view.eta.map(fmt_clock).unwrap_or_else(|| "--".into())),
        ]),
    ]
}

fn coverage_lines(view: &View) -> Vec<Line<'static>> {
    vec![
        Line::from(vec![
            dim("edges "),
            Span::styled(
                fmt_count(view.edges),
                Style::new().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            dim("  "),
            cyan(&format!("{:.1}%", view.density)),
        ]),
        Line::from(vec![
            dim("gain "),
            cyan(&format!("{}/s", fmt_rate(view.edge_gain))),
        ]),
        Line::from(vec![
            dim("corpus "),
            ink(&view.corpus.to_string()),
            dim("  +"),
            phos(&view.found.to_string()),
        ]),
        Line::from(vec![
            dim("seeds "),
            ink(&view.meta.seeds.to_string()),
            dim("  last "),
            ink(&view.last_find.map(fmt_age).unwrap_or_else(|| "--".into())),
        ]),
    ]
}

fn fault_lines(view: &View) -> Vec<Line<'static>> {
    let unique_style = if view.unique_crashes > 0 {
        Style::new().fg(CRIMSON).add_modifier(Modifier::BOLD)
    } else {
        Style::new().fg(INK)
    };
    let mut lines = vec![
        Line::from(vec![
            dim("unique "),
            Span::styled(fmt_count(view.unique_crashes), unique_style),
        ]),
        hangs_line(view),
    ];
    if view.meta.keep_duplicates {
        lines.push(Line::from(vec![
            dim("raw "),
            ink(&fmt_count(view.raw_crashes)),
        ]));
    } else {
        lines.push(Line::from(dim("raw off")));
    }
    let newest = view
        .buckets
        .first()
        .map(|bucket| format!("{} {:08x}", bucket.kind, bucket.pc))
        .unwrap_or_else(|| "none".into());
    lines.push(Line::from(vec![dim("newest "), ink(&newest)]));
    lines
}

fn health_lines(view: &View) -> Vec<Line<'static>> {
    let cmplog = if view.meta.cmplog { "on" } else { "off" };
    vec![
        Line::from(vec![
            dim("cmplog "),
            ink(&fmt_count(view.cmplog_entries)),
            dim("  "),
            ink(cmplog),
        ]),
        Line::from(vec![
            dim("mmio "),
            amber(&fmt_count(view.fallbacks)),
            dim("  slow "),
            amber(&fmt_count(view.slow)),
        ]),
        Line::from(vec![
            dim("mut "),
            ink(&mutator_label(
                &view.meta.protocol,
                view.meta.framing,
                view.meta.cmplog,
            )),
        ]),
        Line::from(vec![
            dim("boot fb "),
            ink(&view.meta.boot_fallbacks.to_string()),
            dim("  slow "),
            ink(&fmt_count(view.meta.boot_slow)),
        ]),
    ]
}

fn throughput_bits(view: &View) -> Vec<Span<'static>> {
    vec![
        dim("exec/s "),
        Span::styled(
            fmt_rate(view.exec_per_sec),
            Style::new().fg(PHOS).add_modifier(Modifier::BOLD),
        ),
        dim("  peak "),
        phos(&fmt_rate(view.peak_exec_per_sec)),
        dim("  avg "),
        ink(&fmt_rate(view.avg_exec_per_sec)),
        dim("  execs "),
        ink(&fmt_count(view.execs)),
    ]
}

fn coverage_bits(view: &View) -> Vec<Span<'static>> {
    vec![
        dim("edges "),
        Span::styled(
            fmt_count(view.edges),
            Style::new().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        dim("  "),
        cyan(&format!("{:.1}%", view.density)),
        dim("  +"),
        cyan(&format!("{}/s", fmt_rate(view.edge_gain))),
        dim("  corpus "),
        ink(&view.corpus.to_string()),
        dim("  seeds "),
        ink(&view.meta.seeds.to_string()),
        dim("  +"),
        phos(&view.found.to_string()),
        dim("  last "),
        ink(&view.last_find.map(fmt_age).unwrap_or_else(|| "--".into())),
    ]
}

fn fault_bits(view: &View) -> Vec<Span<'static>> {
    let unique_style = if view.unique_crashes > 0 {
        Style::new().fg(CRIMSON).add_modifier(Modifier::BOLD)
    } else {
        Style::new().fg(INK)
    };
    let mut bits = vec![
        dim("unique "),
        Span::styled(fmt_count(view.unique_crashes), unique_style),
    ];
    if view.meta.keep_duplicates {
        bits.push(dim("  raw "));
        bits.push(ink(&fmt_count(view.raw_crashes)));
    }
    bits.push(dim("  hangs "));
    bits.push(if view.hangs > 0 {
        amber(&fmt_count(view.hangs))
    } else {
        ink(&fmt_count(view.hangs))
    });
    bits.push(dim("  cmplog "));
    bits.push(ink(&fmt_count(view.cmplog_entries)));
    bits.push(dim(if view.meta.cmplog { " on" } else { " off" }));
    bits
}

fn health_bits(view: &View) -> Vec<Span<'static>> {
    vec![
        dim("mmio "),
        amber(&fmt_count(view.fallbacks)),
        dim("  slow "),
        amber(&fmt_count(view.slow)),
        dim("  mut "),
        ink(&mutator_label(
            &view.meta.protocol,
            view.meta.framing,
            view.meta.cmplog,
        )),
    ]
}

fn hangs_line(view: &View) -> Line<'static> {
    Line::from(vec![
        dim("hangs "),
        if view.hangs > 0 {
            amber(&view.hangs.to_string())
        } else {
            ink("0")
        },
    ])
}

fn header_line(view: &View, width: usize) -> Line<'static> {
    let mut bits = vec![
        kept("JIG", Style::new().fg(AMBER).add_modifier(Modifier::BOLD)),
        opt(view.meta.firmware.clone(), Style::new().fg(INK)),
        kept(
            protocol_badge(&view.meta.protocol),
            Style::new().fg(CYAN).add_modifier(Modifier::BOLD),
        ),
        opt(
            if view.meta.cmplog {
                "CMPLOG".to_string()
            } else {
                "cmplog off".to_string()
            },
            Style::new().fg(if view.meta.cmplog { CYAN } else { MUTED }),
        ),
        opt(
            format!("PC {:08x}", view.meta.checkpoint_pc),
            Style::new().fg(AMBER_DIM),
        ),
        kept(
            format!("{}C", view.meta.cores),
            Style::new().fg(PHOS).add_modifier(Modifier::BOLD),
        ),
        kept(fmt_clock(view.elapsed), Style::new().fg(INK)),
    ];
    if let Some(frac) = view.progress {
        bits.push(opt(gauge(frac, 8), Style::new().fg(PHOS)));
        bits.push(opt(
            format!("{:>3.0}%", frac * 100.0),
            Style::new().fg(PHOS),
        ));
    }
    if view.paused {
        bits.push(kept(
            "HOLD",
            Style::new().fg(BG).bg(AMBER).add_modifier(Modifier::BOLD),
        ));
    }
    let status = status_bit(view);
    pack_header(bits, status, width)
}

struct Bit {
    text: String,
    style: Style,
    keep: bool,
}

fn kept(text: impl Into<String>, style: Style) -> Bit {
    Bit {
        text: text.into(),
        style,
        keep: true,
    }
}

fn opt(text: impl Into<String>, style: Style) -> Bit {
    Bit {
        text: text.into(),
        style,
        keep: false,
    }
}

fn pack_header(mut bits: Vec<Bit>, status: Bit, width: usize) -> Line<'static> {
    loop {
        let line = join_bits(&bits, &status);
        if display_width(&line) <= width || !bits.iter().any(|bit| !bit.keep) {
            return line;
        }
        let Some(index) = bits.iter().rposition(|bit| !bit.keep) else {
            return line;
        };
        bits.remove(index);
    }
}

fn join_bits(bits: &[Bit], status: &Bit) -> Line<'static> {
    let mut spans = Vec::new();
    for (index, bit) in bits.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(" │ ", Style::new().fg(GRID)));
        }
        spans.push(Span::styled(bit.text.clone(), bit.style));
    }
    if !bits.is_empty() {
        spans.push(Span::styled(" │ ", Style::new().fg(GRID)));
    }
    spans.push(Span::styled(status.text.clone(), status.style));
    Line::from(spans)
}

fn display_width(line: &Line) -> usize {
    line.spans
        .iter()
        .map(|span| span.content.chars().count())
        .sum()
}

fn status_bit(view: &View) -> Bit {
    let (label, color) = match view.status {
        Status::Fuzzing => (" FUZZING ", PHOS),
        Status::Stopping => (" STOPPING ", AMBER),
        Status::Done => (" DONE ", CYAN),
    };
    Bit {
        text: label.to_string(),
        style: Style::new().fg(BG).bg(color).add_modifier(Modifier::BOLD),
        keep: true,
    }
}

fn panel(title: &str, accent: Color, focused: bool) -> Block<'static> {
    let border = if focused { AMBER } else { accent };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border))
        .style(Style::new().bg(PANEL).fg(INK))
        .title(Span::styled(
            format!(" {title} "),
            Style::new()
                .fg(if focused { AMBER } else { accent })
                .add_modifier(Modifier::BOLD),
        ))
}

fn gauge(frac: f64, width: usize) -> String {
    let width = width.max(1);
    let filled = ((frac.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    let mut out = String::new();
    for index in 0..width {
        if index < filled {
            out.push('#');
        } else {
            out.push('-');
        }
    }
    out
}

fn fit(text: &str, width: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() > width {
        chars.into_iter().take(width).collect()
    } else {
        let mut out: String = chars.into_iter().collect();
        while out.chars().count() < width {
            out.push(' ');
        }
        out
    }
}

fn trim(text: &str, width: usize) -> String {
    text.chars().take(width).collect()
}

fn fit_grid(inner_w: u16, inner_h: u16, n: usize) -> (usize, usize, usize) {
    if n == 0 || inner_w == 0 || inner_h == 0 {
        return (1, 1, usize::from(inner_w.max(1)));
    }
    let cols = n.div_ceil(inner_h as usize).max(1);
    let rows = n.div_ceil(cols);
    let cell = (inner_w as usize / cols).max(1);
    (cols, rows, cell)
}

fn estimate_rows(width: u16, n: usize, detailed: bool) -> u16 {
    if n == 0 {
        return 1;
    }
    let inner = width.saturating_sub(2).max(1) as usize;
    let min_cell = if detailed { 18 } else { 14 };
    let cols = (inner / min_cell).max(1).min(n);
    n.div_ceil(cols) as u16
}

fn allocate(height: u16, preferred: &[u16], floors: &[u16], flex: usize) -> Vec<u16> {
    let mut out = preferred.to_vec();
    let mut sum: u16 = out.iter().copied().sum();
    if sum < height {
        out[flex] = out[flex].saturating_add(height - sum);
        return out;
    }
    while sum > height {
        let mut progressed = false;
        let mut order = vec![flex];
        order.extend((0..out.len()).rev().filter(|index| *index != flex));
        for index in order {
            if out[index] > floors[index] && sum > height {
                out[index] -= 1;
                sum -= 1;
                progressed = true;
                if sum == height {
                    break;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

fn lengths(heights: &[u16]) -> Vec<Constraint> {
    heights.iter().copied().map(Constraint::Length).collect()
}

fn spans_line(spans: &[Span<'static>]) -> Line<'static> {
    Line::from(spans.to_vec())
}

fn dim(text: &str) -> Span<'static> {
    Span::styled(text.to_string(), Style::new().fg(MUTED))
}

fn ink(text: &str) -> Span<'static> {
    Span::styled(text.to_string(), Style::new().fg(INK))
}

fn phos(text: &str) -> Span<'static> {
    Span::styled(text.to_string(), Style::new().fg(PHOS))
}

fn cyan(text: &str) -> Span<'static> {
    Span::styled(text.to_string(), Style::new().fg(CYAN))
}

fn amber(text: &str) -> Span<'static> {
    Span::styled(text.to_string(), Style::new().fg(AMBER))
}

fn fault_color(view: &View) -> Color {
    if view.unique_crashes > 0 {
        CRIMSON
    } else {
        AMBER_DIM
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::tui::faults::FaultSnap;
    use crate::tui::model::{FeedLine, TargetMeta, Tone, WorkerSnap};
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Buffer;
    use ratatui::Terminal;

    fn view() -> View {
        let workers = (0..24)
            .map(|index| WorkerSnap {
                index,
                execs: 10_000 + index as u64 * 100,
                exec_per_sec: 800.0 - index as f64 * 20.0,
                active: index % 3 == 0,
            })
            .collect();
        View {
            meta: TargetMeta {
                firmware: "gate.bin".into(),
                machine: "fx3u-bench".into(),
                chip: "stm32f103".into(),
                checkpoint_pc: 0x0800_1234,
                boot_ms: 12.4,
                boot_instructions: 2048,
                boot_fallbacks: 3,
                boot_slow: 1,
                boot_status: "idle".into(),
                flash_alias: true,
                protocol: "fx3u".into(),
                cmplog: true,
                framing: true,
                keep_duplicates: true,
                cores: 24,
                seeds: 4,
                iters: Some(50_000),
                seconds: Some(600),
                map_size: 65_536,
                dict_tokens: 0,
            },
            elapsed: Duration::from_secs(62),
            execs: 125_000,
            exec_per_sec: 12_400.0,
            peak_exec_per_sec: 14_100.0,
            avg_exec_per_sec: 11_000.0,
            edges: 8_421,
            density: 12.8,
            edge_gain: 340.0,
            corpus: 86,
            found: 82,
            hangs: 1,
            unique_crashes: 2,
            raw_crashes: 5,
            cmplog_entries: 40_000,
            fallbacks: 18,
            slow: 4,
            last_find: Some(Duration::from_secs(3)),
            progress: Some(0.42),
            eta: Some(Duration::from_secs(90)),
            status: Status::Fuzzing,
            paused: false,
            detailed: false,
            focus: Focus::Crashes,
            workers,
            balance: Some(0.72),
            buckets: vec![
                FaultSnap {
                    kind: "bkpt".into(),
                    pc: 0x0800_1234,
                    lr: 0x0800_0040,
                    hits: 14,
                    smallest: 8,
                    first_seen: Duration::from_secs(3),
                },
                FaultSnap {
                    kind: "unmapped_fetch".into(),
                    pc: 0x0800_2000,
                    lr: 0x0800_0100,
                    hits: 2,
                    smallest: 12,
                    first_seen: Duration::from_secs(11),
                },
            ],
            bucket_overflow: 0,
            events: vec![
                FeedLine {
                    at: Duration::from_secs(0),
                    tone: Tone::Info,
                    text: "checkpoint pc 08001234  fx3u  cmplog on".into(),
                },
                FeedLine {
                    at: Duration::from_secs(3),
                    tone: Tone::Fault,
                    text: "FAULT bkpt  pc 08001234".into(),
                },
            ],
            exec_history: vec![8_000, 9_000, 11_000, 12_400, 12_000],
            edge_history: vec![100, 400, 1_200, 4_000, 8_421],
        }
    }

    fn render(width: u16, height: u16, view: &View) -> Buffer {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, view)).expect("draw");
        terminal.backend().buffer().clone()
    }

    fn text_of(buf: &Buffer) -> String {
        let mut lines = Vec::new();
        for y in 0..buf.area.height {
            let mut line = String::new();
            for x in 0..buf.area.width {
                line.push_str(buf[(x, y)].symbol());
            }
            lines.push(line.trim_end().to_string());
        }
        lines.join("\n")
    }

    fn assert_dashboard(width: u16, height: u16) {
        let buf = render(width, height, &view());
        let text = text_of(&buf);
        for needle in [
            "JIG",
            "FUZZING",
            "FX3U",
            "CMPLOG",
            "W00",
            "W23",
            "bkpt",
            "08001234",
            "exec/s",
            "edges",
            "unique",
            "corpus",
            "fx3u",
            "hangs",
            "q / ctrl-c stop",
        ] {
            assert!(
                text.contains(needle),
                "missing {needle} at {width}x{height}:\n{text}"
            );
        }
    }

    #[test]
    fn wide_and_compact_dashboards_render_the_campaign() {
        assert_dashboard(120, 36);
        assert_dashboard(80, 24);
    }

    #[test]
    fn detailed_focus_and_tiny_terminals_do_not_panic() {
        let mut detailed = view();
        detailed.detailed = true;
        detailed.paused = true;
        detailed.focus = Focus::Events;
        detailed.status = Status::Stopping;
        let _ = render(120, 36, &detailed);
        let _ = render(80, 24, &detailed);
        detailed.focus = Focus::Cores;
        detailed.status = Status::Done;
        let _ = render(80, 24, &detailed);
        let tiny = render(20, 8, &view());
        assert!(text_of(&tiny).contains("JIG"), "{}", text_of(&tiny));
    }

    #[test]
    fn grid_fits_twenty_four_workers_in_a_short_panel() {
        let (cols, rows, cell) = fit_grid(78, 4, 24);
        assert!(cols * rows >= 24, "{cols} x {rows}");
        assert!(cell >= 3, "{cell}");
        assert_eq!(
            allocate(24, &[1, 1, 3, 3, 6, 8, 1], &[1, 0, 2, 3, 4, 3, 1], 5)
                .iter()
                .sum::<u16>(),
            24
        );
        assert_eq!(
            allocate(36, &[3, 3, 6, 5, 6, 8, 1], &[1, 1, 4, 3, 4, 4, 1], 5)
                .iter()
                .sum::<u16>(),
            36
        );
    }
}
