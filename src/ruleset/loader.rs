//! Parse `.ars` binary into raw section data.
//!
//! FST sections support two storage modes via [`ByteSource`]:
//! - in-memory (`from_bytes`) — bytes are copied into an `Arc<[u8]>`
//! - mmap (`from_mmap`) — FST bytes borrow the file mapping, zero-copy;
//!   ideal for large geosite-class rulesets (heap usage drops by an order
//!   of magnitude)

use super::format::*;
use anyhow::{bail, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::sync::Arc;

/// Storage backing FST section bytes. Implements `AsRef<[u8]>` so it can be
/// passed straight to `fst::Set::new`; the two modes are transparent to the
/// matcher.
#[derive(Debug, Clone)]
pub enum ByteSource {
    /// Owned bytes (in-memory parse / from_compiled build).
    Owned(Arc<[u8]>),
    /// Borrowed mmap slice: all sections share one `Arc<Mmap>` and record
    /// their own `[start, end)` range.
    Mmap {
        mmap: Arc<memmap2::Mmap>,
        range: Range<usize>,
    },
}

impl ByteSource {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_ref().is_empty()
    }
}

impl AsRef<[u8]> for ByteSource {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        match self {
            ByteSource::Owned(b) => b,
            ByteSource::Mmap { mmap, range } => &mmap[range.clone()],
        }
    }
}

impl Default for ByteSource {
    fn default() -> Self {
        ByteSource::Owned(Arc::from(&[][..]))
    }
}

impl From<Vec<u8>> for ByteSource {
    fn from(v: Vec<u8>) -> Self {
        ByteSource::Owned(Arc::from(v))
    }
}

#[derive(Debug, Default)]
pub struct LoadedRuleSet {
    pub domain_fst: ByteSource,
    pub domain_suffix_fst: ByteSource,
    /// Exclude (@@) exact domain FST
    pub exclude_domain_fst: ByteSource,
    /// Exclude (@@) suffix FST
    pub exclude_domain_suffix_fst: ByteSource,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<String>,
    /// Exclude (@@) domain regexes
    pub exclude_domain_regexes: Vec<String>,
    pub ipv4_cidrs: Vec<(Ipv4Addr, u8)>,
    pub ipv6_cidrs: Vec<(Ipv6Addr, u8)>,
    pub ports: Vec<(u16, u16)>,
}

impl LoadedRuleSet {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let sections = parse_sections(data)?;
        Self::build_from_sections(data, &sections, None)
    }

    /// Zero-copy load from an mmap'd local `.ars` file.
    ///
    /// FST sections borrow the mapping (`ByteSource::Mmap`); the remaining
    /// sections (CIDR / port / keyword / regex) are small and always decode
    /// into owned structures.
    ///
    /// # Safety contract
    ///
    /// The mapping is `MAP_SHARED` read-only. Callers must update the file
    /// atomically (`mv` / `rename`), never truncate+rewrite in place, or a
    /// stale mapping may hit an out-of-bounds page (`SIGBUS`).
    pub fn from_mmap(mmap: Arc<memmap2::Mmap>) -> Result<Self> {
        let data: &[u8] = &mmap[..];
        let sections = parse_sections(data)?;
        Self::build_from_sections(data, &sections, Some(&mmap))
    }

    fn build_from_sections(
        data: &[u8],
        sections: &[ParsedSection],
        mmap: Option<&Arc<memmap2::Mmap>>,
    ) -> Result<Self> {
        let mut out = Self::default();
        for s in sections {
            let sec_bytes = &data[s.data_range.clone()];
            match s.sec_type {
                SectionType::DomainFst => out.domain_fst = Self::byte_source(data, &s.data_range, mmap),
                SectionType::DomainSuffixFst => {
                    out.domain_suffix_fst = Self::byte_source(data, &s.data_range, mmap)
                }
                SectionType::ExcludeDomainFst => {
                    out.exclude_domain_fst = Self::byte_source(data, &s.data_range, mmap)
                }
                SectionType::ExcludeSuffixFst => {
                    out.exclude_domain_suffix_fst = Self::byte_source(data, &s.data_range, mmap)
                }
                SectionType::DomainKeyword => {
                    out.domain_keywords = decode_strings(sec_bytes)?;
                }
                SectionType::DomainRegex => {
                    out.domain_regexes = decode_strings(sec_bytes)?;
                }
                SectionType::ExcludeDomainRegex => {
                    out.exclude_domain_regexes = decode_strings(sec_bytes)?;
                }
                SectionType::IpCidrV4 => {
                    out.ipv4_cidrs = decode_ipv4(sec_bytes, s.entry_count)?;
                }
                SectionType::IpCidrV6 => {
                    out.ipv6_cidrs = decode_ipv6(sec_bytes, s.entry_count)?;
                }
                SectionType::Port => {
                    out.ports = decode_ports(sec_bytes, s.entry_count)?;
                }
            }
        }
        Ok(out)
    }

    /// Build a single FST section byte source: mmap path borrows, in-memory
    /// path copies into `Arc<[u8]>`.
    #[inline]
    fn byte_source(
        data: &[u8],
        range: &Range<usize>,
        mmap: Option<&Arc<memmap2::Mmap>>,
    ) -> ByteSource {
        match mmap {
            Some(m) => ByteSource::Mmap {
                mmap: m.clone(),
                range: range.clone(),
            },
            None => {
                let slice = &data[range.clone()];
                ByteSource::Owned(Arc::from(slice))
            }
        }
    }
}

/// Parsed single section metadata: type + entry count + byte range.
struct ParsedSection {
    sec_type: SectionType,
    entry_count: usize,
    data_range: Range<usize>,
}

/// Parse the `.ars` header + section headers. No section data is copied;
/// ranges point into `data`.
fn parse_sections(data: &[u8]) -> Result<Vec<ParsedSection>> {
    if data.len() < HEADER_LEN {
        bail!("ars truncated header");
    }
    if data[0..4] != MAGIC {
        bail!("bad ars magic (expected ARST)");
    }
    let version = data[4];
    if version != VERSION {
        bail!("unsupported ars version {version}");
    }
    let section_count = u32::from_le_bytes(data[6..10].try_into().unwrap()) as usize;
    let mut off = HEADER_LEN;
    let mut out = Vec::with_capacity(section_count);

    for _ in 0..section_count {
        if off + SECTION_HEADER_LEN > data.len() {
            bail!("ars truncated section header");
        }
        let ty_b = data[off];
        let entry_count = u32::from_le_bytes(data[off + 1..off + 5].try_into().unwrap()) as usize;
        let byte_len = u32::from_le_bytes(data[off + 5..off + 9].try_into().unwrap()) as usize;
        off += SECTION_HEADER_LEN;
        if off + byte_len > data.len() {
            bail!("ars truncated section data");
        }
        let sec_type = SectionType::try_from(ty_b)
            .map_err(|b| anyhow::anyhow!("unknown ars section type 0x{b:02x}"))?;
        out.push(ParsedSection {
            sec_type,
            entry_count,
            data_range: off..off + byte_len,
        });
        off += byte_len;
    }
    Ok(out)
}

fn decode_strings(data: &[u8]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let len = data[i] as usize;
        i += 1;
        if i + len > data.len() {
            bail!("ars string section truncated");
        }
        let s = std::str::from_utf8(&data[i..i + len])
            .map_err(|_| anyhow::anyhow!("ars invalid utf8"))?
            .to_string();
        out.push(s);
        i += len;
    }
    Ok(out)
}

fn decode_ipv4(data: &[u8], expected: usize) -> Result<Vec<(Ipv4Addr, u8)>> {
    if data.len() != expected * IPV4_ENTRY_LEN {
        bail!(
            "ipv4 section size mismatch: {} vs {} entries",
            data.len(),
            expected
        );
    }
    let mut out = Vec::with_capacity(expected);
    for c in data.as_chunks::<IPV4_ENTRY_LEN>().0 {
        out.push((Ipv4Addr::new(c[0], c[1], c[2], c[3]), c[4]));
    }
    Ok(out)
}

fn decode_ipv6(data: &[u8], expected: usize) -> Result<Vec<(Ipv6Addr, u8)>> {
    if data.len() != expected * IPV6_ENTRY_LEN {
        bail!(
            "ipv6 section size mismatch: {} vs {} entries",
            data.len(),
            expected
        );
    }
    let mut out = Vec::with_capacity(expected);
    for c in data.as_chunks::<IPV6_ENTRY_LEN>().0 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&c[..16]);
        out.push((Ipv6Addr::from(octets), c[16]));
    }
    Ok(out)
}

fn decode_ports(data: &[u8], expected: usize) -> Result<Vec<(u16, u16)>> {
    if data.len() != expected * PORT_ENTRY_LEN {
        bail!(
            "port section size mismatch: {} vs {} entries",
            data.len(),
            expected
        );
    }
    Ok(data
        .as_chunks::<PORT_ENTRY_LEN>()
        .0
        .iter()
        .map(|c| {
            let start = u16::from_le_bytes([c[0], c[1]]);
            let end = u16::from_le_bytes([c[2], c[3]]);
            (start, end)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::compiler::{compile_mihomo_ruleset, write_ars, ProviderBehavior};

    fn compile_and_load(src: &str) -> LoadedRuleSet {
        let compiled =
            compile_mihomo_ruleset(src, Some(ProviderBehavior::Classical)).unwrap();
        let mut buf = Vec::new();
        write_ars(&compiled, &mut buf).unwrap();
        LoadedRuleSet::from_bytes(&buf).unwrap()
    }

    #[test]
    fn roundtrip_basics() {
        let loaded = compile_and_load(
            "DOMAIN,exact.test\nDOMAIN-SUFFIX,google.com\nDOMAIN-KEYWORD,ads\nIP-CIDR,10.0.0.0/8",
        );
        assert!(!loaded.domain_fst.is_empty());
        assert!(!loaded.domain_suffix_fst.is_empty());
        assert_eq!(loaded.domain_keywords, vec!["ads"]);
        assert_eq!(loaded.ipv4_cidrs.len(), 1);
    }

    #[test]
    fn roundtrip_ports() {
        let loaded = compile_and_load("PORT,80\nDST-PORT,8000-9000");
        assert_eq!(loaded.ports, vec![(80, 80), (8000, 9000)]);
    }

    #[test]
    fn roundtrip_exclude() {
        let compiled = crate::ruleset::compiler::CompiledRuleSet {
            domain_suffixes: vec!["block.com".into()],
            exclude_domain_suffixes: vec!["allow.com".into()],
            exclude_domains: vec!["exact.io".into()],
            ..Default::default()
        };
        let mut buf = Vec::new();
        write_ars(&compiled, &mut buf).unwrap();
        let loaded = LoadedRuleSet::from_bytes(&buf).unwrap();
        assert!(!loaded.exclude_domain_fst.is_empty());
        assert!(!loaded.exclude_domain_suffix_fst.is_empty());
    }

    #[test]
    fn bad_magic() {
        assert!(LoadedRuleSet::from_bytes(b"XXXX\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00").is_err());
    }

    #[test]
    fn bad_version() {
        assert!(LoadedRuleSet::from_bytes(b"ARST\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00").is_err());
    }

    /// mmap zero-copy path must produce identical FST bytes and matching
    /// semantics as the in-memory `from_bytes` path.
    #[test]
    fn mmap_load_matches_from_bytes() {
        let src = "DOMAIN-SUFFIX,google.com\nDOMAIN-KEYWORD,ads\nIP-CIDR,10.0.0.0/8";
        let compiled = compile_mihomo_ruleset(src, Some(ProviderBehavior::Classical)).unwrap();
        let mut buf = Vec::new();
        write_ars(&compiled, &mut buf).unwrap();

        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &buf).unwrap();
        let file = std::fs::File::open(tmp.path()).unwrap();
        let mmap = unsafe { memmap2::Mmap::map(&file) }.unwrap();
        let loaded_mmap = LoadedRuleSet::from_mmap(Arc::new(mmap)).unwrap();
        let loaded_mem = LoadedRuleSet::from_bytes(&buf).unwrap();

        assert_eq!(loaded_mmap.domain_fst.as_ref(), loaded_mem.domain_fst.as_ref());
        assert_eq!(
            loaded_mmap.domain_suffix_fst.as_ref(),
            loaded_mem.domain_suffix_fst.as_ref()
        );
        assert_eq!(loaded_mmap.domain_keywords, loaded_mem.domain_keywords);
        assert_eq!(loaded_mmap.ipv4_cidrs, loaded_mem.ipv4_cidrs);

        // end-to-end matching on the mmap path
        let rs = crate::ruleset::RuleSet::from_loaded("mmap-test", loaded_mmap).unwrap();
        assert!(rs.match_domain("www.google.com"));
        assert!(rs.match_domain("ads.example.org"));
        assert!(rs.match_ip("10.1.2.3".parse().unwrap()));
        assert!(!rs.match_domain("unrelated.test"));
    }
}
