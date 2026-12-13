//! Load rule-providers from local files or remote HTTP URLs.
//!
//! Storage is always a file: explicit `path`, or default `rules/<name>.<ext>`.
//! Local binary `.ars` files are loaded via mmap (zero-copy FST).

use super::{
    compile_mihomo_ruleset, compile_singbox_json, is_adguard_text, CompiledRuleSet, ProviderBehavior,
    RuleSet,
};
use crate::app::cache::AppCache;
use crate::config::{RulesetConfig, RulesetStorage};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use tracing::info;

/// Load every rule-provider into matchers.
///
/// - `type: file` — read from path
/// - `type: http` — download from `url`, then save to path / default `rules/<name>.<ext>`
pub async fn load_all(
    list: &[RulesetConfig],
    cache: Option<&AppCache>,
) -> Result<HashMap<String, RuleSet>> {
    let mut out = HashMap::new();
    for rs in list {
        let behavior = behavior_of(rs);
        let loaded = load_one(rs, behavior, cache).await?;
        out.insert(rs.name.clone(), loaded);
    }
    Ok(out)
}

fn behavior_of(rs: &RulesetConfig) -> Option<ProviderBehavior> {
    match rs.ty.as_str() {
        "domain" => Some(ProviderBehavior::Domain),
        "ip" => Some(ProviderBehavior::Ipcidr),
        "classical" => Some(ProviderBehavior::Classical),
        _ => None,
    }
}

/// Force re-download a remote (`type: http`) ruleset and write to storage.
/// Returns the freshly parsed matcher.
pub async fn refresh_remote(
    rs: &RulesetConfig,
    cache: Option<&AppCache>,
) -> Result<RuleSet> {
    if !rs.provider_type.eq_ignore_ascii_case("http") {
        bail!("refresh_remote only applies to type: http providers");
    }
    let url = rs
        .url
        .as_deref()
        .filter(|u| !u.trim().is_empty())
        .with_context(|| format!("rule-provider `{}`: missing url", rs.name))?;
    // The URL can carry a token — log/echo the provider name only.
    tracing::debug!(name = %rs.name, "updating remote ruleset");
    let data = crate::app::http::http_get(url)
        .await
        .with_context(|| format!("download ruleset `{}`", rs.name))?;
    write_storage(rs, &data, cache)?;
    info!(
        name = %rs.name,
        bytes = data.len(),
        dest = storage_label(&rs.storage),
        "ruleset updated and stored"
    );
    parse_bytes(&rs.name, &data, behavior_of(rs), rs.format.as_deref())
}

async fn load_one(
    rs: &RulesetConfig,
    behavior: Option<ProviderBehavior>,
    cache: Option<&AppCache>,
) -> Result<RuleSet> {
    let is_http = rs.provider_type.eq_ignore_ascii_case("http");

    // 1) Prefer existing local storage when not forcing a refresh.
    //    Binary `.ars` files take the mmap zero-copy path.
    let RulesetStorage::File(path) = &rs.storage;
    if path.is_file() {
        if file_is_ars(path)? {
            tracing::debug!(
                name = %rs.name,
                source = path.display().to_string(),
                "loading ruleset from local .ars (mmap)"
            );
            return RuleSet::from_mmap_file(&rs.name, path)
                .with_context(|| format!("load .ars `{}` from {}", rs.name, path.display()));
        }
        let data = std::fs::read(path)
            .with_context(|| format!("read ruleset `{}` from {}", rs.name, path.display()))?;
        tracing::debug!(
            name = %rs.name,
            source = path.display().to_string(),
            bytes = data.len(),
            "loaded ruleset from storage"
        );
        return parse_bytes(&rs.name, &data, behavior, rs.format.as_deref());
    }

    // 2) HTTP download when type is http (or file missing and url present).
    if is_http {
        let url = rs
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .with_context(|| format!("rule-provider `{}`: missing url", rs.name))?;
        tracing::debug!(name = %rs.name, "downloading ruleset");
        let data = crate::app::http::http_get(url)
            .await
            .with_context(|| format!("download ruleset `{}`", rs.name))?;
        write_storage(rs, &data, cache)?;
        tracing::debug!(
            name = %rs.name,
            bytes = data.len(),
            dest = storage_label(&rs.storage),
            "ruleset downloaded and stored"
        );
        return parse_bytes(&rs.name, &data, behavior, rs.format.as_deref());
    }

    // 3) type:file with no data
    let RulesetStorage::File(path) = &rs.storage;
    bail!(
        "rule-provider `{}`: file not found at {} \
         (set path, or use type: http with url)",
        rs.name,
        path.display()
    )
}

/// Check the first 4 bytes of a local file for the `.ars` magic ("ARST").
fn file_is_ars(path: &std::path::Path) -> Result<bool> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("open ruleset file {}", path.display()))?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic).with_context(|| {
        format!("read ruleset header from {}", path.display())
    })?;
    Ok(n == 4 && &magic == b"ARST")
}

fn write_storage(rs: &RulesetConfig, data: &[u8], _cache: Option<&AppCache>) -> Result<()> {
    let RulesetStorage::File(path) = &rs.storage;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create dir {}", parent.display()))?;
        }
    }
    std::fs::write(path, data)
        .with_context(|| format!("write ruleset `{}` to {}", rs.name, path.display()))?;
    Ok(())
}

fn storage_label(s: &RulesetStorage) -> String {
    let RulesetStorage::File(p) = s;
    p.display().to_string()
}

/// Parse raw bytes into a RuleSet.
/// Detects binary `.ars` by magic; otherwise treats as text
/// (mihomo YAML / sing-box JSON / AdGuard).
fn parse_bytes(
    name: &str,
    data: &[u8],
    behavior: Option<ProviderBehavior>,
    format_hint: Option<&str>,
) -> Result<RuleSet> {
    // Binary ARS magic "ARST"
    if data.len() >= 4 && &data[0..4] == b"ARST" {
        return RuleSet::from_bytes(name, data).with_context(|| format!("parse .ars `{name}`"));
    }

    let text = std::str::from_utf8(data)
        .with_context(|| format!("ruleset `{name}` is not UTF-8 text and not .ars binary"))?;

    let fmt = format_hint
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| detect_text_format(text));

    let compiled = match fmt.as_str() {
        "json" => compile_singbox_json(text)?,
        "adguard" => {
            let report = CompiledRuleSet::from_adguard_text(text).with_context(|| {
                format!("parse adguard ruleset `{name}`")
            })?;
            tracing::debug!(
                "parsed adguard ruleset `{name}` (valid={} ignored={} entries={})",
                report.total_lines,
                report.ignored_lines,
                report.ruleset.total_entries(),
            );
            report.ruleset
        }
        _ => compile_mihomo_ruleset(text, behavior)?,
    };

    if fmt != "adguard" {
        tracing::debug!(
            "parsed plaintext ruleset `{name}` (domains={} suffixes={} keywords={} regex={} v4={} v6={} ports={})",
            compiled.domains.len(),
            compiled.domain_suffixes.len(),
            compiled.domain_keywords.len(),
            compiled.domain_regexes.len(),
            compiled.ipv4_cidrs.len(),
            compiled.ipv6_cidrs.len(),
            compiled.ports.len(),
        );
    }
    RuleSet::from_compiled(name, compiled)
}

fn detect_text_format(text: &str) -> String {
    let t = text.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        "json".into()
    } else if is_adguard_text(text) {
        "adguard".into()
    } else {
        "yaml".into()
    }
}
