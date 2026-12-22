//! Ruleset loading: binary `.ars` **or** plaintext (mihomo YAML / text /
//! sing-box JSON / AdGuard text).
//!
//! Plaintext providers are parsed into an in-memory matcher directly — there is
//! **no** intermediate `.ars` compilation step at runtime. The `ruleset-convert`
//! CLI remains available if you still want to pre-build binary files offline;
//! local `.ars` files are loaded via mmap (zero-copy FST).

pub mod adguard;
mod format;
mod compiler;
mod loader;
mod matcher;
mod provider;

pub use compiler::{
    compile_mihomo_ruleset, compile_singbox_json, write_ars, CompiledRuleSet, ProviderBehavior,
};
pub use matcher::RuleSet;
pub use provider::{load_all as load_all_providers, refresh_remote};

use anyhow::{bail, Context, Result};
use std::path::Path;

/// Convert a ruleset source file → `.ars` (offline helper; not used at runtime).
///
/// Format is auto-detected: sing-box JSON, AdGuard text, or mihomo YAML/text.
pub fn convert_to_ars(input: &Path, output: &Path, behavior: Option<ProviderBehavior>) -> Result<()> {
    let raw = std::fs::read_to_string(input)
        .with_context(|| format!("read {input:?}"))?;
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let compiled = if ext == "json" {
        if behavior.is_some() {
            bail!("--behavior applies to mihomo YAML/text sources only; sing-box JSON is self-describing");
        }
        compile_singbox_json(&raw)?
    } else if is_adguard_text(&raw) {
        if behavior.is_some() {
            bail!("--behavior does not apply to AdGuard sources");
        }
        let report = CompiledRuleSet::from_adguard_text(&raw)?;
        tracing::info!(
            "adguard: {} valid lines, {} ignored",
            report.total_lines,
            report.ignored_lines
        );
        report.ruleset
    } else {
        compile_mihomo_ruleset(&raw, behavior)?
    };
    let mut out = std::fs::File::create(output)
        .with_context(|| format!("create {output:?}"))?;
    write_ars(&compiled, &mut out)?;
    tracing::info!(
        "wrote .ars {output:?} (domains={} suffixes={} keywords={} regex={} v4={} v6={} ports={} excludes={})",
        compiled.domains.len(),
        compiled.domain_suffixes.len(),
        compiled.domain_keywords.len(),
        compiled.domain_regexes.len(),
        compiled.ipv4_cidrs.len(),
        compiled.ipv6_cidrs.len(),
        compiled.ports.len(),
        compiled.exclude_domains.len() + compiled.exclude_domain_suffixes.len(),
    );
    Ok(())
}

/// Heuristic: does this text look like an AdGuard / AdBlock ruleset?
/// AdGuard lines typically start with `||`, `@@`, `!`, or are hosts-style;
/// mihomo YAML has a `payload:` key and sing-box JSON starts with `{`.
pub fn is_adguard_text(text: &str) -> bool {
    let mut adguardish = 0usize;
    let mut other = 0usize;
    for line in text.lines().take(64) {
        let l = line.trim_start();
        if l.is_empty() {
            continue;
        }
        if l.starts_with("||") || l.starts_with("@@") || l.starts_with('!') {
            adguardish += 1;
        } else {
            other += 1;
        }
    }
    adguardish > 0 && adguardish >= other
}
