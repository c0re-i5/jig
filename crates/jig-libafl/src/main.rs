/* SPDX-License-Identifier: MIT */
//! `jig-libafl replay` boots a YAML campaign and runs seeds.
//! `jig-libafl fuzz` mutates those seeds from the checkpoint.
//! `jig-libafl frontier` replays a corpus and lists one-sided branches.
//! `jig-libafl triage` replays crash files and groups them by fault signature.
//! `jig-libafl [N]` is the original USART echo smoke.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use jig_libafl::campaign::Campaign;
use jig_libafl::config::load_config;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        let which = args
            .iter()
            .find(|arg| {
                matches!(
                    arg.as_str(),
                    "replay" | "fuzz" | "frontier" | "triage" | "inspect" | "init" | "probe"
                )
            })
            .map(|arg| arg.as_str());
        print!("{}", usage(which));
        return ExitCode::SUCCESS;
    }
    if args.is_empty() || (args.len() == 1 && args[0].parse::<usize>().is_ok()) {
        let n = args.first().and_then(|arg| arg.parse().ok()).unwrap_or(8);
        return match jig_libafl::run(n) {
            Ok(summary) => {
                println!("execs: {}", summary.execs);
                for (index, report) in summary.reports.iter().enumerate() {
                    println!(
                        "  [{index}] input {} bytes  tx {} bytes  insns {}  fast_blocks {}  edges {}  idle {}  slow {}  mmio_reads {} addrs {}  uc {}",
                        report.input.len(),
                        report.tx.len(),
                        report.instructions,
                        report.fast_blocks,
                        report.edges,
                        report.idle_halted,
                        report.slow_blocks,
                        report.mmio_reads,
                        format_addrs(&report.mmio_addrs),
                        report.uc_status,
                    );
                }
                println!("per-exec path:");
                let mut table = String::new();
                jig_libafl::pathmap::write_table(&mut table);
                print!("{table}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("jig-libafl: {err}");
                ExitCode::from(1)
            }
        };
    }
    match drive(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("jig-libafl: {err}");
            ExitCode::from(1)
        }
    }
}

fn drive(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("frontier") {
        return frontier_cli(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("triage") {
        return triage_cli(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("inspect") {
        return inspect_cli(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("init") {
        return init_cli(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("probe") {
        return probe_cli(&args[1..]);
    }
    let mut mode = String::new();
    let mut config: Option<PathBuf> = None;
    let mut firmware: Option<PathBuf> = None;
    let mut seeds: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut iters: Option<u64> = None;
    let mut seconds: Option<u64> = None;
    let mut cores: usize = 1;
    let mut stats_secs: u64 = 2;
    let mut cmplog = true;
    let mut keep_duplicates = false;
    let mut tui = false;
    let mut protocol = jig_libafl::protocol::ProtocolMode::Auto;
    let mut idle_instructions: Option<u64> = None;
    let mut dict: Option<PathBuf> = None;
    let mut auto_dict: Option<bool> = None;
    let mut verify = false;
    let mut index = 0;
    if let Some(first) = args.first() {
        if first == "replay" || first == "fuzz" {
            mode = first.clone();
            index = 1;
        }
    }
    while index < args.len() {
        let arg = &args[index];
        let next = || -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--config" => {
                config = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--firmware" => {
                firmware = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--seeds" => {
                seeds = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--out" => {
                out = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--iters" => {
                iters = Some(
                    next()?
                        .parse()
                        .map_err(|_| "--iters must be an integer".to_string())?,
                );
                index += 2;
            }
            "--seconds" => {
                seconds = Some(
                    next()?
                        .parse()
                        .map_err(|_| "--seconds must be an integer".to_string())?,
                );
                index += 2;
            }
            "--cores" => {
                cores = next()?
                    .parse()
                    .map_err(|_| "--cores must be an integer".to_string())?;
                if cores == 0 {
                    return Err("--cores must be at least 1".to_string());
                }
                index += 2;
            }
            "--stats-secs" => {
                stats_secs = next()?
                    .parse()
                    .map_err(|_| "--stats-secs must be an integer".to_string())?;
                if stats_secs == 0 {
                    return Err("--stats-secs must be at least 1".to_string());
                }
                index += 2;
            }
            "--verify" => {
                verify = true;
                index += 1;
            }
            "--cmplog" => {
                cmplog = true;
                index += 1;
            }
            "--no-cmplog" => {
                cmplog = false;
                index += 1;
            }
            "--keep-duplicates" => {
                keep_duplicates = true;
                index += 1;
            }
            "--tui" => {
                tui = true;
                index += 1;
            }
            "--protocol" => {
                protocol = jig_libafl::protocol::parse_protocol(&next()?)?;
                index += 2;
            }
            "--idle-instructions" => {
                idle_instructions = Some(
                    next()?
                        .parse()
                        .map_err(|_| "--idle-instructions must be an integer".to_string())?,
                );
                index += 2;
            }
            "--dict" => {
                dict = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--auto-dict" => {
                auto_dict = Some(true);
                index += 1;
            }
            "--no-auto-dict" => {
                auto_dict = Some(false);
                index += 1;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if mode.is_empty() {
        mode = if verify {
            "replay".into()
        } else if out.is_some() {
            "fuzz".into()
        } else {
            return Err("pass replay, fuzz, or --verify".into());
        };
    }
    let config_path = config.ok_or("pass --config <yaml>")?;
    let cfg = load_config(&config_path)?;
    let firmware_path = cfg.resolve_firmware(&config_path, firmware.as_deref())?;
    let image = fs::read(&firmware_path)
        .map_err(|err| format!("cannot read {}: {err}", firmware_path.display()))?;
    let mut campaign = Campaign::boot(&cfg, &image)?;
    let boot = &campaign.boot;
    println!("checkpoint_pc: {:#010x}", boot.checkpoint_pc);
    println!("boot_instructions: {}", boot.boot_instructions);
    println!("boot_fallbacks: {}", format_list(&boot.boot_fallbacks));
    println!("boot_slow: {}", boot.boot_slow);
    println!("boot_ms: {:.3}", boot.boot_ms);
    if let Some(idle) = idle_instructions {
        if idle > 0 && !campaign.has_idle_channel() {
            eprintln!(
                "jig-libafl: --idle-instructions {idle} ignored; this config has no UART, USB CDC, I2C, or SPI fuzz channel"
            );
            campaign.set_exec_idle(None);
        } else {
            campaign.set_exec_idle(if idle == 0 { None } else { Some(idle) });
        }
    }
    let seed_dir = seeds.ok_or("pass --seeds <dir>")?;
    let files = read_seeds(&seed_dir)?;
    if mode == "replay" {
        for (name, bytes) in &files {
            let report = campaign.exec_one(bytes)?;
            println!(
                "seed {name}: status {} instructions {} edges {} wall_ms {:.3} fallbacks {} slow {} pc {:#010x} tx {}",
                report.status,
                report.instructions,
                report.edges,
                report.wall_ms,
                report.fallbacks,
                report.slow,
                report.pc,
                hex_bytes(&report.tx),
            );
        }
        return Ok(());
    }
    let out = out.ok_or("fuzz needs --out <dir>")?;
    fs::create_dir_all(&out).map_err(|err| format!("cannot create {}: {err}", out.display()))?;
    let bodies: Vec<Vec<u8>> = files.into_iter().map(|(_, bytes)| bytes).collect();
    let mut options = jig_libafl::fuzz::FuzzOptions::single(iters, seconds);
    options.cores = cores;
    options.stats_every = std::time::Duration::from_secs(stats_secs);
    options.cmplog = cmplog;
    options.keep_duplicates = keep_duplicates;
    options.protocol = protocol;
    options.tui = tui;
    options.firmware_name = firmware_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("firmware")
        .to_string();
    options.machine_name = cfg.name.clone();
    options.chip_name = cfg.chip.clone().unwrap_or_default();
    options.flash_alias = cfg.memory.iter().any(|region| region.name == "flash_alias");
    let yaml_auto = cfg.fuzz.as_ref().map(|fuzz| fuzz.auto_dict).unwrap_or(true);
    let auto = auto_dict.unwrap_or(yaml_auto);
    let dict_path = if let Some(path) = dict {
        Some(path)
    } else {
        cfg.fuzz
            .as_ref()
            .and_then(|fuzz| fuzz.dictionary.as_ref())
            .map(|raw| {
                let path = PathBuf::from(raw);
                if path.is_absolute() {
                    path
                } else {
                    config_path.parent().unwrap_or(Path::new(".")).join(path)
                }
            })
    };
    options.tokens =
        jig_libafl::dict::collect_tokens(&image, cfg.load_base, dict_path.as_deref(), auto)?;
    options.reboot = Some((cfg, image));
    let summary = jig_libafl::fuzz::run(campaign, &bodies, &out, &options)?;
    println!("execs: {}", summary.execs);
    println!("exec_per_sec: {:.1}", summary.exec_per_sec);
    println!("corpus: {}", summary.corpus);
    println!("coverage: {}", summary.coverage);
    println!("unique_crashes: {}", summary.crashes);
    if keep_duplicates {
        println!("raw_crashes: {}", summary.raw_crashes);
    }
    println!("hangs: {}", summary.hangs);
    println!("protocol: {}", summary.protocol.as_str());
    println!("cmplog: {}", if summary.cmplog { "on" } else { "off" });
    println!("cmplog_entries: {}", summary.cmplog_entries);
    println!("dict_tokens: {}", options.tokens.len());
    Ok(())
}

fn triage_cli(args: &[String]) -> Result<(), String> {
    let mut config: Option<PathBuf> = None;
    let mut firmware: Option<PathBuf> = None;
    let mut crashes: Option<PathBuf> = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let next = || -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--config" => {
                config = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--firmware" => {
                firmware = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--crashes" | "--crash" => {
                if crashes.is_some() {
                    return Err("pass only one of --crashes and --crash".into());
                }
                crashes = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--json" => {
                json = true;
                index += 1;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let config_path = config.ok_or("pass --config <yaml>")?;
    let cfg = load_config(&config_path)?;
    let firmware_path = cfg.resolve_firmware(&config_path, firmware.as_deref())?;
    let image = fs::read(&firmware_path)
        .map_err(|err| format!("cannot read {}: {err}", firmware_path.display()))?;
    let crashes = crashes.ok_or("pass --crashes <dir> or --crash <file>")?;
    let inputs = jig_libafl::triage::read_crash_inputs(&crashes)?;
    let mut campaign = Campaign::boot(&cfg, &image)?;
    if !json {
        let boot = &campaign.boot;
        println!("checkpoint_pc: {:#010x}", boot.checkpoint_pc);
        println!("boot_instructions: {}", boot.boot_instructions);
        println!("boot_fallbacks: {}", format_list(&boot.boot_fallbacks));
        println!("boot_slow: {}", boot.boot_slow);
        println!("boot_ms: {:.3}", boot.boot_ms);
    }
    let report = jig_libafl::triage::replay(&mut campaign, &inputs)?;
    if json {
        print!("{}", jig_libafl::triage::format_json(&report));
    } else {
        print!("{}", jig_libafl::triage::format_text(&report));
    }
    Ok(())
}

fn frontier_cli(args: &[String]) -> Result<(), String> {
    let mut config: Option<PathBuf> = None;
    let mut firmware: Option<PathBuf> = None;
    let mut corpus: Option<PathBuf> = None;
    let mut top: usize = 30;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let next = || -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--config" => {
                config = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--firmware" => {
                firmware = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--corpus" | "--seeds" => {
                if corpus.is_some() {
                    return Err("pass only one of --corpus and --seeds".into());
                }
                corpus = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--top" => {
                top = next()?
                    .parse()
                    .map_err(|_| "--top must be an integer".to_string())?;
                index += 2;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let config_path = config.ok_or("pass --config <yaml>")?;
    let cfg = load_config(&config_path)?;
    let firmware_path = cfg.resolve_firmware(&config_path, firmware.as_deref())?;
    let image = fs::read(&firmware_path)
        .map_err(|err| format!("cannot read {}: {err}", firmware_path.display()))?;
    let mut campaign = Campaign::boot(&cfg, &image)?;
    let boot = &campaign.boot;
    println!("checkpoint_pc: {:#010x}", boot.checkpoint_pc);
    println!("boot_instructions: {}", boot.boot_instructions);
    println!("boot_fallbacks: {}", format_list(&boot.boot_fallbacks));
    println!("boot_slow: {}", boot.boot_slow);
    println!("boot_ms: {:.3}", boot.boot_ms);
    let corpus = corpus.ok_or("pass --corpus <dir>")?;
    let files = read_seeds(&corpus)?;
    let bodies: Vec<Vec<u8>> = files.into_iter().map(|(_, bytes)| bytes).collect();
    let report = jig_libafl::frontier::analyze(&mut campaign, &bodies, top)?;
    print!("{}", jig_libafl::frontier::format_report(&report));
    Ok(())
}

fn read_seeds(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    if !dir.is_dir() {
        return Err(format!("seeds directory not found: {}", dir.display()));
    }
    let mut names: Vec<_> = fs::read_dir(dir)
        .map_err(|err| err.to_string())?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    names.sort();
    if names.is_empty() {
        return Err(format!("no seeds in {}", dir.display()));
    }
    let mut out = Vec::new();
    for path in names {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("seed")
            .to_string();
        let bytes =
            fs::read(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        out.push((name, bytes));
    }
    Ok(out)
}

fn format_list(addrs: &[u32]) -> String {
    if addrs.is_empty() {
        return "[]".to_string();
    }
    let body = addrs
        .iter()
        .map(|addr| format!("{addr:#x}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{body}]")
}

fn hex_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

fn parse_hex_u32(text: &str, flag: &str) -> Result<u32, String> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| format!("{flag} must be a valid hex u32"))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| format!("{flag} must be a valid integer or 0x... hex"))
    }
}

fn inspect_cli(args: &[String]) -> Result<(), String> {
    let mut firmware: Option<PathBuf> = None;
    let mut base: Option<u32> = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let next = || -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--firmware" => {
                firmware = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--base" => {
                base = Some(parse_hex_u32(&next()?, "--base")?);
                index += 2;
            }
            "--json" => {
                json = true;
                index += 1;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let path = firmware.ok_or("inspect needs --firmware <image>")?;
    let raw = fs::read(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let report = jig_libafl::firmware::inspect_firmware(&raw, base)?;
    if json {
        print!("{}", jig_libafl::firmware::format_inspect_json(&report));
    } else {
        print!("{}", jig_libafl::firmware::format_inspect_text(&report));
    }
    Ok(())
}

fn init_cli(args: &[String]) -> Result<(), String> {
    let mut firmware: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut chip: Option<String> = None;
    let mut base: Option<u32> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let next = || -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--firmware" => {
                firmware = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--out" => {
                out = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--chip" => {
                chip = Some(next()?);
                index += 2;
            }
            "--base" => {
                base = Some(parse_hex_u32(&next()?, "--base")?);
                index += 2;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let path = firmware.ok_or("init needs --firmware <image>")?;
    let raw = fs::read(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let report = jig_libafl::firmware::inspect_firmware(&raw, base)?;
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("target");
    let yaml = jig_libafl::firmware::generate_init_yaml(&report, chip.as_deref(), name, false)?;
    if let Some(out_path) = out {
        fs::write(&out_path, &yaml)
            .map_err(|err| format!("cannot write {}: {err}", out_path.display()))?;
        println!("wrote {}", out_path.display());
    } else {
        print!("{yaml}");
    }
    Ok(())
}

fn probe_cli(args: &[String]) -> Result<(), String> {
    let mut firmware: Option<PathBuf> = None;
    let mut config: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut chip: Option<String> = None;
    let mut base: Option<u32> = None;
    let mut max_instructions = jig_libafl::probe::DEFAULT_MAX_INSTRUCTIONS;
    let mut idle_instructions: Option<u64> = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let next = || -> Result<String, String> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--firmware" => {
                firmware = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--config" => {
                config = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--out" => {
                out = Some(PathBuf::from(next()?));
                index += 2;
            }
            "--chip" => {
                chip = Some(next()?);
                index += 2;
            }
            "--base" => {
                base = Some(parse_hex_u32(&next()?, "--base")?);
                index += 2;
            }
            "--max-instructions" => {
                max_instructions = next()?
                    .parse()
                    .map_err(|_| "--max-instructions must be an integer".to_string())?;
                index += 2;
            }
            "--idle-instructions" => {
                idle_instructions = Some(
                    next()?
                        .parse()
                        .map_err(|_| "--idle-instructions must be an integer".to_string())?,
                );
                index += 2;
            }
            "--json" => {
                json = true;
                index += 1;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let path = firmware.ok_or("probe needs --firmware <image>")?;
    let raw = fs::read(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let cfg = match &config {
        Some(cfg_path) => Some(load_config(cfg_path)?),
        None => None,
    };
    let opts = jig_libafl::probe::ProbeOptions {
        max_instructions,
        chip_override: chip,
        base_override: base,
        idle_instructions,
        ..Default::default()
    };
    let report = jig_libafl::probe::run_probe(&raw, cfg.as_ref(), &opts)?;
    if let Some(out_path) = out {
        if report.active_channel.is_some() {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("target");
            let yaml = jig_libafl::probe::generate_probe_yaml(&report, name)?;
            fs::write(&out_path, &yaml)
                .map_err(|err| format!("cannot write {}: {err}", out_path.display()))?;
        }
    }
    if json {
        print!("{}", jig_libafl::probe::format_probe_json(&report));
    } else {
        print!("{}", jig_libafl::probe::format_probe_text(&report));
    }
    Ok(())
}

fn usage(which: Option<&str>) -> String {
    let replay = "\
jig-libafl replay --config <yaml> --firmware <image> --seeds <dir> [--verify]

  Boot the chip, print the checkpoint, and run each seed once.
  --verify   accepted for the differential harness; replay is the default with it
";
    let fuzz = "\
jig-libafl fuzz --config <yaml> --firmware <image> --seeds <dir> --out <dir> [options]

  Mutate seeds from the checkpoint. <out>/corpus, <out>/crashes, and <out>/hangs
  are created. An existing <out>/corpus is loaded with --seeds.
  --iters <N>         stop after N executions across all cores (default 8)
  --seconds <S>       stop after S seconds of wall time
  --cores <N>         worker count (default 1). Workers share <out>/corpus
  --stats-secs <S>    progress line interval in seconds (default 2)
  --protocol <mode>   auto (default), none, fx3u, or modbus-rtu.
                      auto uses fuzz.protocol when the yaml sets it, otherwise
                      the seed framing. none leaves checksums untouched so a
                      run can be compared with --protocol fx3u
  --cmplog            trace Thumb compares on the scheduled input, then
                      input-to-state before havoc (default)
  --no-cmplog         havoc only, for an A/B run at full execution speed
  --keep-duplicates   write every distinct crashing input under crashes/.
                      The default keeps one file per fault signature
                      (kind, crash PC, and LR) so a resumed run does not
                      fill crashes/ with the same bucket again.
                      unique_crashes in the stats line counts signatures
  --tui               open the bench dashboard on a terminal. Workers keep
                      fuzzing; the screen redraws on the UI thread. q or
                      ctrl-c stops the run and prints the usual summary.
                      When stdout is not a terminal, fuzzing continues with
                      the --stats-secs lines
  --dict <path>       AFL/libFuzzer dictionary. Overrides fuzz.dictionary
  --auto-dict         extract tokens from the loaded image (default)
  --no-auto-dict      skip automatic token extraction
  --idle-instructions <N>
                      per-exec idle limit. 0 clears it
";
    let frontier = "\
jig-libafl frontier --config <yaml> [--firmware <image>] --corpus <dir> [--top N]

  Replay the corpus from the checkpoint and list conditional branches that
  only ever fall through or only ever are taken.
  --seeds <dir>   alias of --corpus
  --top <N>       one-sided branches to print (default 30)
";
    let triage = "\
jig-libafl triage --config <yaml> [--firmware <image>] (--crashes <dir> | --crash <file>) [--json]

  Boot to the checkpoint once, replay every crash input, and group the ones
  that fault by kind, crash PC, and LR. Each bucket lists its member count,
  fault kind, PC, LR, SP, xPSR, r0-r12, MMIO fallback count, the smallest
  reproducer, and the member filenames.
  --json          print one JSON object instead of the text report
";
    let smoke = "\
jig-libafl [N]

  USART echo smoke. N is the input count (default 8).
";
    let inspect = "\
jig-libafl inspect --firmware <image> [--base <hex>] [--json]

  Detect ELF32, Intel HEX, or raw binary, inspect the vector table and
  peripheral constants, and suggest a built-in chip profile.
";
    let init = "\
jig-libafl init --firmware <image> [--out <yaml>] [--chip <profile>] [--base <hex>]

  Generate a starter YAML config from static firmware inspection.
";
    let probe = "\
jig-libafl probe --firmware <image> [--config <yaml>] [--out <yaml>] [--chip <profile>] [--max-instructions <N>] [--idle-instructions <N>] [--json]

  Boot on 1 core, watch all UARTs and USB OTG CDC enumeration, select the
  active input channel and checkpoint, or print stall diagnostics.
  --idle-instructions <N>
                  idle window written into a ready YAML config (default 10000).
                  0 disables the recommendation
";
    match which {
        Some("replay") => format!("Usage:\n{replay}"),
        Some("fuzz") => format!("Usage:\n{fuzz}"),
        Some("frontier") => format!("Usage:\n{frontier}"),
        Some("triage") => format!("Usage:\n{triage}"),
        Some("inspect") => format!("Usage:\n{inspect}"),
        Some("init") => format!("Usage:\n{init}"),
        Some("probe") => format!("Usage:\n{probe}"),
        _ => format!(
            "Usage:\n{smoke}\n{inspect}\n{init}\n{probe}\n{replay}\n{fuzz}\n{frontier}\n{triage}"
        ),
    }
}

fn format_addrs(addrs: &[u32]) -> String {
    if addrs.is_empty() {
        return "-".to_string();
    }
    addrs
        .iter()
        .map(|addr| format!("{addr:#x}"))
        .collect::<Vec<_>>()
        .join(",")
}
