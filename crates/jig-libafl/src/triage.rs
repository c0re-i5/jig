/* SPDX-License-Identifier: MIT */
//! Replay crash inputs from one checkpoint and group them by fault signature.
//!
//! The runner is the standalone campaign. It does not load Python.

use std::collections::BTreeMap;
use std::path::Path;

use crate::campaign::Campaign;
use crate::fault::FaultRecord;

#[derive(Clone, Debug)]
pub struct Member {
    pub name: String,
    pub path: String,
    pub len: usize,
}

#[derive(Clone, Debug)]
pub struct Bucket {
    pub signature: String,
    pub fault: FaultRecord,
    pub members: Vec<Member>,
}

impl Bucket {
    pub fn smallest(&self) -> &Member {
        self.members
            .iter()
            .min_by(|left, right| left.len.cmp(&right.len).then(left.name.cmp(&right.name)))
            .expect("bucket has a member")
    }
}

#[derive(Clone, Debug)]
pub struct TriageReport {
    pub inputs: usize,
    pub quiet: Vec<String>,
    pub buckets: Vec<Bucket>,
}

pub fn replay(
    campaign: &mut Campaign,
    inputs: &[(String, String, Vec<u8>)],
) -> Result<TriageReport, String> {
    let mut groups: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut quiet = Vec::new();
    for (name, path, bytes) in inputs {
        let report = campaign.exec_one(bytes)?;
        let Some(fault) = report.fault else {
            quiet.push(name.clone());
            continue;
        };
        let member = Member {
            name: name.clone(),
            path: path.clone(),
            len: bytes.len(),
        };
        let signature = fault.signature();
        if let Some(bucket) = groups.get_mut(&signature) {
            let (cur_len, cur_name) = {
                let current = bucket.smallest();
                (current.len, current.name.clone())
            };
            let replace = member.len < cur_len || (member.len == cur_len && member.name < cur_name);
            if replace {
                bucket.fault = fault;
            }
            bucket.members.push(member);
        } else {
            groups.insert(
                signature.clone(),
                Bucket {
                    signature,
                    fault,
                    members: vec![member],
                },
            );
        }
    }
    for bucket in groups.values_mut() {
        bucket
            .members
            .sort_by(|left, right| left.name.cmp(&right.name));
    }
    let buckets: Vec<_> = groups.into_values().collect();
    Ok(TriageReport {
        inputs: inputs.len(),
        quiet,
        buckets,
    })
}

pub fn format_text(report: &TriageReport) -> String {
    let mut out = String::new();
    let crashing: usize = report
        .buckets
        .iter()
        .map(|bucket| bucket.members.len())
        .sum();
    out.push_str(&format!("inputs: {}\n", report.inputs));
    out.push_str(&format!("crashing: {crashing}\n"));
    out.push_str(&format!("buckets: {}\n", report.buckets.len()));
    if !report.quiet.is_empty() {
        out.push_str(&format!("not_crashing: {}\n", report.quiet.join(", ")));
    }
    for (index, bucket) in report.buckets.iter().enumerate() {
        let fault = &bucket.fault;
        out.push('\n');
        out.push_str(&format!(
            "#{}  members {}  {}  pc {:#010x}  lr {:#010x}  sp {:#010x}  xpsr {:#010x}\n",
            index + 1,
            bucket.members.len(),
            fault.kind,
            fault.pc,
            fault.lr,
            fault.sp,
            fault.xpsr,
        ));
        match fault.fault_addr {
            Some(addr) => out.push_str(&format!("    fault_addr {addr:#010x}\n")),
            None => out.push_str("    fault_addr -\n"),
        }
        out.push_str(&format!("    fallbacks {}\n", fault.fallbacks));
        out.push_str("    ");
        for (reg, value) in fault.regs.iter().enumerate() {
            if reg == 7 {
                out.push('\n');
                out.push_str("    ");
            } else if reg != 0 {
                out.push(' ');
            }
            out.push_str(&format!("r{reg} {value:#010x}"));
        }
        out.push('\n');
        let smallest = bucket.smallest();
        out.push_str(&format!(
            "    smallest: {} ({} bytes)\n",
            smallest.path, smallest.len
        ));
        let names = bucket
            .members
            .iter()
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("    members: {names}\n"));
    }
    out
}

pub fn format_json(report: &TriageReport) -> String {
    let crashing: usize = report
        .buckets
        .iter()
        .map(|bucket| bucket.members.len())
        .sum();
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"inputs\": {},\n", report.inputs));
    out.push_str(&format!("  \"crashing\": {crashing},\n"));
    out.push_str(&format!("  \"buckets\": {},\n", report.buckets.len()));
    out.push_str("  \"not_crashing\": [");
    for (index, name) in report.quiet.iter().enumerate() {
        if index != 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("\"{}\"", json_escape(name)));
    }
    out.push_str("],\n");
    out.push_str("  \"groups\": [\n");
    for (index, bucket) in report.buckets.iter().enumerate() {
        if index != 0 {
            out.push_str(",\n");
        }
        let fault = &bucket.fault;
        let smallest = bucket.smallest();
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"signature\": \"{}\",\n",
            json_escape(&bucket.signature)
        ));
        out.push_str(&format!("      \"members\": {},\n", bucket.members.len()));
        out.push_str(&format!(
            "      \"kind\": \"{}\",\n",
            json_escape(&fault.kind)
        ));
        out.push_str(&format!("      \"pc\": \"{:#010x}\",\n", fault.pc));
        out.push_str(&format!("      \"lr\": \"{:#010x}\",\n", fault.lr));
        out.push_str(&format!("      \"sp\": \"{:#010x}\",\n", fault.sp));
        out.push_str(&format!("      \"xpsr\": \"{:#010x}\",\n", fault.xpsr));
        match fault.fault_addr {
            Some(addr) => out.push_str(&format!("      \"fault_address\": \"{addr:#010x}\",\n")),
            None => out.push_str("      \"fault_address\": null,\n"),
        }
        out.push_str(&format!("      \"fallbacks\": {},\n", fault.fallbacks));
        out.push_str("      \"regs\": {");
        for (reg, value) in fault.regs.iter().enumerate() {
            if reg != 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"r{reg}\": \"{value:#010x}\""));
        }
        out.push_str("},\n");
        out.push_str(&format!(
            "      \"smallest\": {{\"path\": \"{}\", \"bytes\": {}}},\n",
            json_escape(&smallest.path),
            smallest.len
        ));
        out.push_str("      \"files\": [");
        for (file_index, member) in bucket.members.iter().enumerate() {
            if file_index != 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"{}\"", json_escape(&member.name)));
        }
        out.push_str("]\n    }");
    }
    if report.buckets.is_empty() {
        out.push_str("]\n}\n");
    } else {
        out.push_str("\n  ]\n}\n");
    }
    out
}

pub fn read_crash_inputs(path: &Path) -> Result<Vec<(String, String, Vec<u8>)>, String> {
    if path.is_file() {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("crash")
            .to_string();
        let bytes =
            std::fs::read(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        return Ok(vec![(name, path.display().to_string(), bytes)]);
    }
    if !path.is_dir() {
        return Err(format!("crash path not found: {}", path.display()));
    }
    let mut names: Vec<_> = std::fs::read_dir(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|item| {
            item.is_file()
                && !item
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("")
                    .starts_with('.')
        })
        .collect();
    names.sort();
    if names.is_empty() {
        return Err(format!("no crash files in {}", path.display()));
    }
    let mut out = Vec::new();
    for item in names {
        let name = item
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("crash")
            .to_string();
        let bytes =
            std::fs::read(&item).map_err(|err| format!("cannot read {}: {err}", item.display()))?;
        out.push((name, item.display().to_string(), bytes));
    }
    Ok(out)
}

fn json_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}
