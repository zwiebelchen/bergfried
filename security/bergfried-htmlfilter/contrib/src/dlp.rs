//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Data loss prevention: what must not leave the network is looked for in uploads
//! and forms. Texts of office files, archives and PDF files are read, too. What
//! was found is never logged, only how much of it.

use crate::codec::Decoder;
use crate::icap::Head;
use crate::urls::{contains, parse_network};
use flate2::write::{DeflateDecoder, MultiGzDecoder};
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

type Network = (IpAddr, u8);

/// text of one upload, more is not looked at
const MAX_TEXT: usize = 48 * 1024 * 1024;
const MAX_ENTRIES: usize = 3000;
const MAX_DEPTH: u32 = 4;
const PDF_TIME: Duration = Duration::from_secs(20);
/// words in one step of a fingerprint
const WORDS: usize = 8;
const MAX_PRINTS: usize = 3000;

#[derive(Default, Clone, serde::Deserialize)]
#[serde(default)]
struct RuleText {
    id: String,
    /// is it only for some users, or not for some? The addresses are in a file of their own.
    users: bool,
    users_exempt: bool,
    name: String,
    block: bool,
    kinds: Vec<String>,
    count: usize,
    words: Vec<String>,
    patterns: Vec<String>,
    documents: Vec<Document>,
    share: usize,
    clients: Vec<String>,
    clients_exempt: Vec<String>,
    /// servers that may get the data
    allowed: Vec<String>,
}

#[derive(Default, Clone, serde::Deserialize)]
#[serde(default)]
struct Document {
    name: String,
    print: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    rules: Vec<RuleText>,
    /// so much of a body is held back and looked at
    pub limit: usize,
    pub events: String,
    /// nothing passes that could not be looked at
    pub required: bool,
}

/// where the users of a rule are logged on
#[derive(Default, Clone, serde::Deserialize)]
#[serde(default)]
struct Members {
    users: Vec<String>,
    users_exempt: Vec<String>,
}

struct Rule {
    users: Vec<Network>,
    users_exempt: Vec<Network>,
    text: RuleText,
    clients: Vec<Network>,
    clients_exempt: Vec<Network>,
    words: Option<Regex>,
    patterns: Vec<Regex>,
    prints: Vec<(String, u64, HashSet<u64>)>,
}

#[derive(Default)]
pub struct Dlp {
    pub settings: Settings,
    rules: Vec<Rule>,
}

#[derive(Debug, PartialEq, Clone)]
pub struct Finding {
    pub rule: String,
    pub block: bool,
    /// "3 IBAN", never the data
    pub what: String,
    pub file: String,
}

/// a piece of an upload
struct Piece {
    file: String,
    text: String,
}

#[derive(Default)]
struct Pieces {
    list: Vec<Piece>,
    size: usize,
    entries: usize,
    /// names of files nobody can read without a password
    locked: Vec<String>,
}

impl Dlp {
    pub fn load(filename: &str, members: &str) -> Dlp {
        if filename.is_empty() {
            return Dlp::default();
        }
        match std::fs::read_to_string(filename).map_err(|e| e.to_string()).and_then(|x| Dlp::parse(&x, &std::fs::read_to_string(members).unwrap_or_default())) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("{filename}: {e}");
                Dlp::default()
            }
        }
    }

    pub fn parse(text: &str, members: &str) -> Result<Dlp, String> {
        // without the file nobody is known: rules for users wait, exceptions do not apply
        let members: HashMap<String, Members> = serde_json::from_str(members).unwrap_or_default();
        let mut settings: Settings = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut rules = Vec::new();
        for text in std::mem::take(&mut settings.rules) {
            let networks = |x: &[String]| x.iter().filter_map(|n| parse_network(n)).collect::<Vec<_>>();
            let build = |x: &str| RegexBuilder::new(x).case_insensitive(true).size_limit(4 << 20).build();
            let words: Vec<String> = text.words.iter().map(|x| x.split_whitespace().map(regex::escape).collect::<Vec<_>>().join(r"\s+"))
                .filter(|x| !x.is_empty()).collect();
            let mut patterns = Vec::new();
            for x in &text.patterns {
                match build(x) {
                    Ok(r) => patterns.push(r),
                    Err(e) => eprintln!("data rule {}: {x}: {e}", text.name),
                }
            }
            let who = members.get(&text.id).cloned().unwrap_or_default();
            rules.push(Rule {
                users: networks(&who.users),
                users_exempt: networks(&who.users_exempt),
                // a word starts and ends where something else than a letter or digit is; words may start with a sign, too
                words: if words.is_empty() { None } else { build(&format!(r"(?:^|[^\p{{L}}\p{{N}}])(?:{})(?:$|[^\p{{L}}\p{{N}}])", words.join("|"))).ok() },
                patterns,
                prints: text.documents.iter().filter_map(|x| read_print(&x.print).map(|(m, p)| (x.name.clone(), m, p))).collect(),
                clients: networks(&text.clients),
                clients_exempt: networks(&text.clients_exempt),
                text,
            });
        }
        if settings.limit == 0 {
            settings.limit = 20 << 20;
        }
        Ok(Dlp { settings, rules })
    }

    pub fn count(&self) -> usize {
        self.rules.len()
    }

    fn rules_for(&self, client: IpAddr, host: &str) -> Vec<&Rule> {
        let client = client.to_canonical();
        let inside = |x: &[Network]| x.iter().any(|n| contains(n, client));
        self.rules.iter().filter(|x| (x.text.clients.is_empty() || inside(&x.clients)) && !inside(&x.clients_exempt)
            && (!x.text.users || inside(&x.users)) && !(x.text.users_exempt && inside(&x.users_exempt))
            && !x.text.allowed.iter().any(|a| host == a || host.strip_suffix(a.as_str()).is_some_and(|h| h.ends_with('.')))).collect()
    }

    pub fn wanted(&self, client: IpAddr, host: &str) -> bool {
        !self.rules_for(client, host).is_empty()
    }

    /// one entry per rule that applies, rules that block first
    pub fn check(&self, client: IpAddr, host: &str, head: &Head, path: &str, body: &[u8]) -> Vec<Finding> {
        let rules = self.rules_for(client, host);
        let mut pieces = Pieces::default();
        read_body(&mut pieces, head, path, body);
        let mut result: Vec<Finding> = rules.iter().filter_map(|rule| rule.check(&pieces)).collect();
        result.sort_by_key(|x| !x.block);
        result
    }
}

impl Rule {
    fn check(&self, pieces: &Pieces) -> Option<Finding> {
        let finding = |what: String, file: &str| Some(Finding { rule: self.text.name.clone(), block: self.text.block, what, file: file.to_string() });
        if self.text.kinds.iter().any(|x| x == "encrypted") {
            if let Some(x) = pieces.locked.first() {
                return finding("encrypted file".into(), x);
            }
        }
        for piece in &pieces.list {
            if self.words.as_ref().is_some_and(|x| x.is_match(&piece.text)) {
                return finding("a word of the list".into(), &piece.file);
            }
            for x in &self.prints {
                if let Some(part) = share(&piece.text, x.1, &x.2).filter(|n| *n >= self.text.share.max(1)) {
                    return finding(format!("{part} % of the document {}", x.0), &piece.file);
                }
            }
        }
        // the same number twice counts once, in all files of the upload together
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut file = "";
        for kind in &self.text.kinds {
            let mut seen = HashSet::new();
            for piece in &pieces.list {
                let before = seen.len();
                find(kind, &piece.text, &mut seen);
                if seen.len() > before && file.is_empty() {
                    file = &piece.file;
                }
            }
            if !seen.is_empty() {
                counts.insert(label(kind), seen.len());
            }
        }
        let mut seen = HashSet::new();
        for piece in &pieces.list {
            let before = seen.len();
            for x in &self.patterns {
                seen.extend(x.find_iter(&piece.text).take(10_000).map(|m| m.as_str().to_string()));
            }
            if seen.len() > before && file.is_empty() {
                file = &piece.file;
            }
        }
        if !seen.is_empty() {
            counts.insert("own pattern", seen.len());
        }
        let total: usize = counts.values().sum();
        if total == 0 || total < self.text.count {
            return None;
        }
        finding(counts.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", "), file)
    }
}

fn label(kind: &str) -> &'static str {
    match kind {
        "iban" => "IBAN",
        "card" => "card number",
        "taxid" => "German tax ID",
        "pension" => "German pension insurance number",
        "secret" => "key or token",
        _ => "?",
    }
}

fn regex(text: &str) -> Regex {
    Regex::new(text).expect("constant")
}

static IBAN: LazyLock<Regex> = LazyLock::new(|| regex(r"\b[A-Za-z]{2}[0-9]{2}(?:[ \u{a0}-]?[A-Za-z0-9]{2,4}){3,8}"));
static CARD: LazyLock<Regex> = LazyLock::new(|| regex(r"[3-6][0-9]{3}(?:[ \u{a0}-]?[0-9]{4}){2}[ \u{a0}-]?[0-9]{4}|3[47][0-9]{2}[ \u{a0}-]?[0-9]{6}[ \u{a0}-]?[0-9]{5}|2[2-7][0-9]{2}(?:[ \u{a0}-]?[0-9]{4}){3}"));
static TAX: LazyLock<Regex> = LazyLock::new(|| regex(r"[1-9][0-9][ ]?[0-9]{3}[ ]?[0-9]{3}[ ]?[0-9]{3}"));
static TAX_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)steuer|id-?nr|identifikationsnummer|tax\s?id|\btin\b"));
static PENSION: LazyLock<Regex> = LazyLock::new(|| regex(r"\b[0-9]{2}[ ]?[0-9]{6}[ ]?[A-Za-z][ ]?[0-9]{3}\b"));
static SECRET: LazyLock<Regex> = LazyLock::new(|| regex(concat!(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    r"|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abprs]-[0-9]+-[A-Za-z0-9-]{20,}|\bsk_live_[A-Za-z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{35}\b")));

fn digits(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

/// not a part of a longer number or word
fn alone(text: &str, start: usize, end: usize) -> bool {
    let joins = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | ',' | '-' | '%');
    let after = text[end..].chars().next();
    // "4111 1111 1111 1111." and "...1111, " at the end of a sentence
    let sentence = matches!(after, Some('.' | ',')) && !text[end..].chars().nth(1).is_some_and(|c| c.is_ascii_digit());
    !text[..start].chars().next_back().is_some_and(joins) && (sentence || !after.is_some_and(joins))
}

fn find(kind: &str, text: &str, seen: &mut HashSet<String>) {
    match kind {
        "iban" => {
            for m in IBAN.find_iter(text) {
                if let Some(x) = iban(m.as_str()) {
                    seen.insert(x);
                }
            }
        }
        "card" => {
            for m in CARD.find_iter(text) {
                let number = digits(m.as_str());
                if alone(text, m.start(), m.end()) && card(&number) {
                    seen.insert(number);
                }
            }
        }
        "taxid" => {
            for m in TAX.find_iter(text) {
                let number = digits(m.as_str());
                if !alone(text, m.start(), m.end()) || !tax_id(&number) {
                    continue;
                }
                // one of eleven numbers is right by chance, the word has to be near
                let from = (0..=m.start().saturating_sub(80)).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
                if TAX_WORD.is_match(&text[from..m.start()]) {
                    seen.insert(number);
                }
            }
        }
        "pension" => {
            for m in PENSION.find_iter(text) {
                let x: String = m.as_str().chars().filter(|c| *c != ' ').collect::<String>().to_ascii_uppercase();
                if pension(&x) {
                    seen.insert(x);
                }
            }
        }
        "secret" => seen.extend(SECRET.find_iter(text).enumerate().map(|(i, m)| if m.as_str().starts_with('-') { format!("key {i}") } else { m.as_str().to_string() })),
        _ => {}
    }
}

/// the regular expression may have taken words behind the number, too
fn iban(text: &str) -> Option<String> {
    let all: String = text.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_uppercase();
    let size = match &all[..2] {
        "NO" => 15, "BE" => 16, "DK" | "FI" | "FO" | "GL" | "NL" | "FK" | "SD" => 18, "MK" | "SI" => 19,
        "AT" | "BA" | "EE" | "KZ" | "LT" | "LU" | "XK" | "MN" => 20, "CH" | "HR" | "LI" | "LV" => 21,
        "BG" | "BH" | "CR" | "DE" | "GB" | "GE" | "IE" | "ME" | "RS" | "VA" => 22, "AE" | "GI" | "IL" | "IQ" | "SO" | "TL" | "OM" => 23,
        "AD" | "CZ" | "ES" | "MD" | "PK" | "RO" | "SA" | "SE" | "SK" | "TN" | "VG" => 24, "LY" | "PT" | "ST" => 25, "IS" | "TR" => 26,
        "FR" | "GR" | "IT" | "MC" | "MR" | "SM" | "DJ" | "BI" => 27, "AL" | "AZ" | "BY" | "CY" | "DO" | "GT" | "HU" | "LB" | "NI" | "PL" | "SV" => 28,
        "BR" | "EG" | "PS" | "QA" | "UA" => 29, "JO" | "KW" | "MU" | "YE" => 30, "MT" | "SC" => 31, "LC" => 32, "RU" => 33,
        _ => return None,
    };
    let number = all.get(..size)?;
    let rest = number[4..].bytes().chain(number[..4].bytes()).fold(0u32, |r, c| match c {
        b'0'..=b'9' => (r * 10 + u32::from(c - b'0')) % 97,
        _ => (r * 100 + u32::from(c - b'A') + 10) % 97,
    });
    (rest == 1).then(|| number.to_string())
}

fn card(number: &str) -> bool {
    let two: u32 = number[..2].parse().unwrap_or(0);
    let four: u32 = number[..4].parse().unwrap_or(0);
    let known = match number.len() {
        15 => two == 34 || two == 37,
        16 => number.starts_with('4') || (51..=55).contains(&two) || (2221..=2720).contains(&four) || four == 6011 || two == 65 || (3528..=3589).contains(&four),
        _ => false,
    };
    let sum: u32 = number.bytes().rev().enumerate().map(|(i, c)| {
        let x = u32::from(c - b'0') * if i % 2 == 1 { 2 } else { 1 };
        if x > 9 { x - 9 } else { x }
    }).sum();
    known && sum % 10 == 0 && number.bytes().collect::<HashSet<_>>().len() > 1
}

fn tax_id(number: &str) -> bool {
    let d: Vec<u32> = number.bytes().map(|c| u32::from(c - b'0')).collect();
    if d.len() != 11 {
        return false;
    }
    // exactly one digit comes twice or three times in the first ten
    let mut often = [0; 10];
    d[..10].iter().for_each(|x| often[*x as usize] += 1);
    if often.iter().filter(|x| **x > 1).count() != 1 || often.iter().any(|x| *x > 3) {
        return false;
    }
    let product = d[..10].iter().fold(10, |p, x| {
        let sum = (x + p) % 10;
        (if sum == 0 { 10 } else { sum }) * 2 % 11
    });
    (11 - product) % 10 == d[10]
}

fn pension(x: &str) -> bool {
    let b = x.as_bytes();
    let day: u32 = x[2..4].parse().unwrap_or(0);
    let month: u32 = x[4..6].parse().unwrap_or(0);
    if !(1..=31).contains(&day) && !(51..=81).contains(&day) || !(1..=12).contains(&month) {
        return false;
    }
    let letter = format!("{:02}", b[8] - b'A' + 1);
    let all = format!("{}{letter}{}", &x[..8], &x[9..11]);
    let sum: u32 = all.bytes().zip([2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1]).map(|(c, f)| {
        let p = u32::from(c - b'0') * f;
        p / 10 + p % 10
    }).sum();
    sum % 10 == u32::from(b[11] - b'0')
}

// ---------------------------------------------------------------- fingerprints

fn steps(text: &str) -> impl Iterator<Item = u64> + '_ {
    let mut words: std::collections::VecDeque<u64> = std::collections::VecDeque::with_capacity(WORDS);
    let hash = |bytes: &mut dyn Iterator<Item = u8>| bytes.fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    text.split(|c: char| !c.is_alphanumeric()).filter(|x| !x.is_empty()).filter_map(move |word| {
        if words.len() == WORDS {
            words.pop_front();
        }
        words.push_back(hash(&mut word.to_lowercase().bytes()));
        // the last mix spreads the low bits, they select what is kept
        (words.len() == WORDS).then(|| {
            let h = hash(&mut words.iter().flat_map(|x| x.to_le_bytes()));
            (h ^ (h >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 16
        })
    })
}

/// "4:base64": the steps whose value can be divided by 4, wherever they are in a text. The text can not be read from it.
fn fingerprint(text: &str) -> Option<String> {
    let all: HashSet<u64> = steps(text).collect();
    let mut part = 1u64;
    while all.iter().filter(|x| **x % part == 0).count() > MAX_PRINTS {
        part *= 2;
    }
    let mut kept: Vec<u64> = all.into_iter().filter(|x| x % part == 0).collect();
    kept.sort_unstable();
    if kept.is_empty() {
        return None;
    }
    Some(format!("{part}:{}", encode64(&kept.iter().flat_map(|x| x.to_le_bytes()[..6].to_vec()).collect::<Vec<u8>>())))
}

fn read_print(text: &str) -> Option<(u64, HashSet<u64>)> {
    let (part, data) = text.split_once(':')?;
    let data = decode64(data.as_bytes())?;
    let part = part.parse().ok().filter(|x| *x > 0)?;
    Some((part, data.chunks_exact(6).map(|x| x.iter().rev().fold(0, |a, b| a << 8 | u64::from(*b))).collect())).filter(|x: &(u64, HashSet<u64>)| !x.1.is_empty())
}

/// percent of the document that is in the text, None: nothing or by chance
fn share(text: &str, part: u64, document: &HashSet<u64>) -> Option<usize> {
    let found = steps(text).filter(|x| x % part == 0 && document.contains(x)).collect::<HashSet<_>>().len();
    (found >= 3.min(document.len())).then(|| (found * 100 / document.len()).max(1))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode64(data: &[u8]) -> String {
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i > c.len() { '=' } else { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char });
        }
    }
    out
}

/// also the alphabet for addresses, line breaks are left out
fn decode64(data: &[u8]) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::with_capacity(data.len() * 3 / 4), 0u32, 0);
    for c in data {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'\r' | b'\n' => continue,
            b'=' => break,
            _ => return None,
        };
        bits = bits << 6 | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

// ------------------------------------------------------------------- reading

fn parameter(value: &str, name: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|x| {
        let (k, v) = x.split_once('=')?;
        (k.trim().eq_ignore_ascii_case(name)).then(|| v.trim().trim_matches('"').to_string())
    })
}

fn position(data: &[u8], what: &[u8]) -> Option<usize> {
    data.windows(what.len()).position(|x| x == what)
}

fn percent(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < data.len() || i + 2 == data.len() - 1 => {
                match std::str::from_utf8(&data[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok()) {
                    Some(x) => {
                        out.push(x);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b'&' => out.push(b'\n'),
            x => out.push(x),
        }
        i += 1;
    }
    out
}

fn read_body(pieces: &mut Pieces, head: &Head, path: &str, body: &[u8]) {
    let plain;
    let mut body = body;
    if let Some(encoding) = head.get("Content-Encoding") {
        if let Some(mut decoder) = Decoder::new(Some(encoding)) {
            let mut out = Vec::new();
            for x in body.chunks(16 * 1024) {
                match decoder.push(x) {
                    Ok(x) => out.extend(x),
                    Err(_) => break,
                }
                if out.len() > MAX_TEXT {
                    break;
                }
            }
            plain = out;
            body = &plain;
        }
    }
    let kind = head.get("Content-Type").unwrap_or("").to_string();
    let low = kind.to_ascii_lowercase();
    if low.starts_with("multipart/") {
        if let Some(boundary) = parameter(&kind, "boundary").filter(|x| !x.is_empty()) {
            return multipart(pieces, &boundary, body, 0);
        }
    }
    if low.starts_with("application/x-www-form-urlencoded") {
        return content(pieces, "", &percent(body), 0);
    }
    let name = head.get("Content-Disposition").and_then(|x| parameter(x, "filename"))
        .unwrap_or_else(|| {
            let last = path.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or("");
            if last.contains('.') { String::from_utf8_lossy(&percent(last.as_bytes())).into_owned() } else { String::new() }
        });
    content(pieces, &name, body, 0);
}

fn multipart(pieces: &mut Pieces, boundary: &str, body: &[u8], depth: u32) {
    let line = [b"--", boundary.as_bytes()].concat();
    let mut rest = match position(body, &line) {
        Some(x) => &body[x + line.len()..],
        None => return content(pieces, "", body, depth + 1),
    };
    while !rest.starts_with(b"--") {
        let end = position(rest, &line);
        let part = &rest[..end.unwrap_or(rest.len())];
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let (fields, data) = match position(part, b"\r\n\r\n") {
            Some(x) => (String::from_utf8_lossy(&part[..x]).into_owned(), &part[x + 4..]),
            None => (String::new(), part),
        };
        let field = |name: &str| fields.lines().find_map(|x| x.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|x| x.1.trim().to_string()));
        let name = field("Content-Disposition").and_then(|x| parameter(&x, "filename")).unwrap_or_default();
        let coded = field("Content-Transfer-Encoding").is_some_and(|x| x.eq_ignore_ascii_case("base64"));
        match coded.then(|| decode64(data)).flatten() {
            Some(x) => content(pieces, &name, &x, depth + 1),
            None => match field("Content-Type").filter(|x| x.to_ascii_lowercase().starts_with("multipart/")).and_then(|x| parameter(&x, "boundary")) {
                Some(x) if depth < MAX_DEPTH && !x.is_empty() => multipart(pieces, &x, data, depth + 1),
                _ => content(pieces, &name, data, depth + 1),
            },
        }
        match end {
            Some(x) => rest = &rest[x + line.len()..],
            None => return,
        }
    }
}

impl Pieces {
    fn add(&mut self, file: &str, text: String) {
        if self.size < MAX_TEXT && !text.is_empty() {
            self.size += text.len();
            let file: String = file.chars().filter(|c| !c.is_control()).take(120).collect();
            self.list.push(Piece { file, text });
        }
    }
}

/// unpacks into memory, not more than the limit: archives can be made to explode
struct Limited(Vec<u8>, usize);

impl Write for Limited {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.len() + data.len() > self.1 {
            return Err(io::Error::other("too large"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// decides by the content, names can lie
fn content(pieces: &mut Pieces, name: &str, data: &[u8], depth: u32) {
    pieces.entries += 1;
    if depth > MAX_DEPTH || pieces.entries > MAX_ENTRIES || pieces.size >= MAX_TEXT || data.len() < 4 {
        return;
    }
    let room = MAX_TEXT - pieces.size;
    if data.starts_with(b"PK\x03\x04") {
        return archive(pieces, name, data, depth);
    }
    if data.starts_with(&[0x1f, 0x8b]) {
        let mut out = MultiGzDecoder::new(Limited(Vec::new(), room));
        let _ = out.write_all(data);
        let _ = out.flush();
        let inner = std::mem::take(&mut out.get_mut().0);
        return content(pieces, name.strip_suffix(".gz").unwrap_or(name), &inner, depth + 1);
    }
    if data[..data.len().min(1024)].windows(5).any(|x| x == b"%PDF-") {
        match pdf(data) {
            Ok(text) => pieces.add(name, text),
            Err(true) => pieces.locked.push(name.to_string()),
            Err(false) => {}
        }
        return;
    }
    if data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]) {
        // office files with a password are in the old format, too
        let wide: Vec<u8> = "EncryptedPackage".bytes().flat_map(|x| [x, 0]).collect();
        if position(data, &wide).is_some() {
            pieces.locked.push(name.to_string());
            return;
        }
        return pieces.add(name, strings(data));
    }
    if data.starts_with(b"7z\xbc\xaf\x27\x1c") || data.starts_with(b"Rar!") {
        // not opened at all, for the rules it is as good as encrypted
        pieces.locked.push(name.to_string());
        return;
    }
    let media: [&[u8]; 8] = [b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"OggS", b"\x1aE\xdf\xa3", b"ID3", b"wOF2"];
    if media.iter().any(|x| data.starts_with(x)) || data.len() > 12 && &data[4..8] == b"ftyp" {
        return;
    }
    let start = &data[..data.len().min(4096)];
    let text = if data.starts_with(&[0xff, 0xfe]) || data.starts_with(&[0xfe, 0xff]) {
        let little = data[0] == 0xff;
        String::from_utf16_lossy(&data[2..].chunks_exact(2).map(|x| if little { u16::from_le_bytes([x[0], x[1]]) } else { u16::from_be_bytes([x[0], x[1]]) }).collect::<Vec<_>>())
    } else if start.iter().filter(|x| **x < 9 || (14..32).contains(*x)).count() * 50 > start.len() {
        strings(data)
    } else {
        match std::str::from_utf8(data) {
            Ok(x) => x.to_string(),
            Err(e) if e.valid_up_to() + 4 > data.len() => String::from_utf8_lossy(data).into_owned(),
            // Windows-1252 and the like
            Err(_) => data.iter().map(|x| *x as char).collect(),
        }
    };
    embedded(pieces, name, &text, depth);
    let first = text.trim_start().chars().next();
    let mut text = text;
    if matches!(first, Some('{' | '[' | '"' | ')')) || text.contains("\\\"") {
        // JSON, often with more JSON as a text inside
        for _ in 0..3 {
            if text.contains('\\') {
                text = unescape(&text);
            }
        }
    }
    if matches!(first, Some('<')) {
        text = markup(&text);
    }
    pieces.add(name, text);
}

/// files as base64 in JSON, XML or mail
fn embedded(pieces: &mut Pieces, name: &str, text: &str, depth: u32) {
    static CODED: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:[A-Za-z0-9+/_-]{60,}(?:\r?\n|\\r\\n|\\n)?)+[A-Za-z0-9+/_-]*"));
    if depth >= MAX_DEPTH {
        return;
    }
    for m in CODED.find_iter(text).take(50) {
        if m.len() < 160 {
            continue;
        }
        let coded = if m.as_str().contains('\\') { m.as_str().replace("\\r", "").replace("\\n", "") } else { m.as_str().to_string() };
        if let Some(data) = decode64(coded.as_bytes()) {
            // only what is a file or a text, the rest are keys and pictures
            let known = data.starts_with(b"PK\x03\x04") || data.starts_with(b"%PDF-") || data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]) || data.starts_with(&[0x1f, 0x8b]);
            if known || std::str::from_utf8(&data).is_ok() {
                content(pieces, name, &data, depth + 1);
            }
        }
    }
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    let mut high: Option<u32> = None;
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'r' | 't') => out.push('\n'),
            Some('u') => {
                let code = chars.clone().take(4).collect::<String>();
                if let Some(x) = (code.len() == 4).then(|| u32::from_str_radix(&code, 16).ok()).flatten() {
                    chars.nth(3);
                    match (high.take(), x) {
                        (_, 0xd800..=0xdbff) => high = Some(x),
                        (Some(h), 0xdc00..=0xdfff) => out.extend(char::from_u32(0x10000 + ((h - 0xd800) << 10) + (x - 0xdc00))),
                        _ => out.extend(char::from_u32(x)),
                    }
                }
            }
            Some(x) => out.push(x),
            None => {}
        }
    }
    out
}

/// readable parts of binary files, also with two bytes per character
fn strings(data: &[u8]) -> String {
    let mut out = String::new();
    let mut run = String::new();
    let mut flush = |run: &mut String| {
        if run.chars().count() >= 5 {
            out.push_str(run);
            out.push('\n');
        }
        run.clear();
    };
    let good = |c: u8| (32..127).contains(&c) || c >= 0xc0;
    for x in data {
        if good(*x) { run.push(*x as char) } else { flush(&mut run) }
    }
    flush(&mut run);
    for start in 0..2 {
        for x in data.get(start..).unwrap_or(&[]).chunks_exact(2) {
            if x[1] == 0 && good(x[0]) { run.push(x[0] as char) } else { flush(&mut run) }
        }
        flush(&mut run);
    }
    out
}

/// Text of XML and HTML. Office cuts words into pieces: only the end of a paragraph or cell separates.
fn markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len() / 2);
    let mut rest = text;
    while let Some(i) = rest.find('<') {
        entities(&rest[..i], &mut out);
        let tag = &rest[i + 1..];
        let Some(end) = tag.find('>') else {
            rest = "";
            break;
        };
        let name = tag[..end].trim_start_matches('/').split([' ', '/', '\t', '\n', '\r']).next().unwrap_or("");
        let name = name.rsplit(':').next().unwrap_or("");
        if !matches!(name, "r" | "t" | "rPr" | "span" | "b" | "i" | "u" | "a" | "em" | "strong" | "font" | "proofErr" | "lang" | "rFonts" | "sz" | "szCs" | "color"
            | "bookmarkStart" | "bookmarkEnd" | "latin" | "solidFill" | "srgbClr" | "noProof" | "s") && !out.ends_with('\n') {
            out.push('\n');
        }
        rest = &tag[end + 1..];
    }
    entities(rest, &mut out);
    out
}

fn entities(text: &str, out: &mut String) {
    if !text.contains('&') {
        return out.push_str(text);
    }
    out.push_str(&text.replace("&nbsp;", " ").replace("&#160;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&"));
}

/// Zip files, and office files, which are the same. The directory at the end counts.
fn archive(pieces: &mut Pieces, name: &str, data: &[u8], depth: u32) {
    let two = |i: usize| data.get(i..i + 2).map_or(0, |x| usize::from(u16::from_le_bytes([x[0], x[1]])));
    let four = |i: usize| data.get(i..i + 4).map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize);
    let from = data.len().saturating_sub(65_557);
    let Some(end) = data[from..].windows(4).rposition(|x| x == b"PK\x05\x06").map(|x| x + from) else {
        // cut off, or something that only looks like an archive
        pieces.locked.push(name.to_string());
        return;
    };
    let mut at = four(end + 16);
    let mut locked = false;
    let office = |x: &str| x.ends_with(".xml") || x.ends_with(".rels");
    while data.get(at..at + 4) == Some(b"PK\x01\x02") && pieces.entries < MAX_ENTRIES && pieces.size < MAX_TEXT {
        let (flags, method, packed) = (two(at + 8), two(at + 10), four(at + 20));
        let (names, extra, comment, local) = (two(at + 28), two(at + 30), two(at + 32), four(at + 42));
        let entry = String::from_utf8_lossy(data.get(at + 46..at + 46 + names).unwrap_or(&[])).into_owned();
        at += 46 + names + extra + comment;
        if flags & 1 == 1 {
            locked = true;
            continue;
        }
        let start = local + 30 + two(local + 26) + two(local + 28);
        let Some(raw) = data.get(start..start.saturating_add(packed)).filter(|x| !x.is_empty()) else { continue };
        let inner;
        let raw = match method {
            0 => raw,
            8 => {
                let mut out = DeflateDecoder::new(Limited(Vec::new(), MAX_TEXT - pieces.size));
                let _ = out.write_all(raw);
                let _ = out.flush();
                inner = std::mem::take(&mut out.get_mut().0);
                &inner
            }
            _ => {
                locked = true;
                continue;
            }
        };
        if office(&entry) {
            pieces.entries += 1;
            pieces.add(name, markup(&String::from_utf8_lossy(raw)));
        } else {
            content(pieces, &format!("{name}/{entry}").trim_start_matches('/').to_string(), raw, depth + 1);
        }
    }
    if locked {
        pieces.locked.push(name.to_string());
    }
}

/// Text of a PDF file, read by a process of its own without any rights: the format is a mess.
/// Err(true): only with a password
fn pdf(data: &[u8]) -> Result<String, bool> {
    let program = std::env::current_exe().map_err(|_| false)?;
    let mut child = Command::new(program).arg("-pdf").env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| false)?;
    let (mut input, output) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let started = Instant::now();
    let result = std::thread::scope(|scope| {
        scope.spawn(move || {
            let _ = input.write_all(data);
        });
        let reader = scope.spawn(move || {
            let mut text = Vec::new();
            let _ = output.take(MAX_TEXT as u64).read_to_end(&mut text);
            text
        });
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let text = reader.join().unwrap_or_default();
                    return match status.code() {
                        Some(0) => Ok(String::from_utf8_lossy(&text).into_owned()),
                        Some(3) => Err(true),
                        _ => Err(false),
                    };
                }
                Ok(None) if started.elapsed() < PDF_TIME && !reader.is_finished() => std::thread::sleep(Duration::from_millis(3)),
                Ok(None) if started.elapsed() < PDF_TIME => std::thread::sleep(Duration::from_millis(1)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(false);
                }
            }
        }
    });
    result
}

#[cfg(target_os = "freebsd")]
fn no_rights() {
    // Capsicum: from here on only standard input and output work
    if unsafe { libc::cap_enter() } != 0 {
        std::process::exit(4);
    }
}

#[cfg(not(target_os = "freebsd"))]
fn no_rights() {}

/// "bergfried-icapd -pdf": a file on standard input, its text on standard output
pub fn pdf_process() -> ! {
    let limit = |what, value: u64| {
        let x = libc::rlimit { rlim_cur: value as _, rlim_max: value as _ };
        unsafe { libc::setrlimit(what, &x) };
    };
    limit(libc::RLIMIT_AS, 768 << 20);
    limit(libc::RLIMIT_CPU, PDF_TIME.as_secs());
    limit(libc::RLIMIT_CORE, 0);
    no_rights();
    let mut data = Vec::new();
    let _ = io::stdin().read_to_end(&mut data);
    std::panic::set_hook(Box::new(|_| {}));
    // deep nesting needs a large stack
    let worker = std::thread::Builder::new().stack_size(64 << 20).spawn(move || pdf_extract::extract_text_from_mem(&data));
    match worker.map(|x| x.join()) {
        Ok(Ok(Ok(text))) => {
            let _ = io::stdout().write_all(text.as_bytes());
            std::process::exit(0)
        }
        Ok(Ok(Err(e))) => std::process::exit(if format!("{e:?}").to_lowercase().contains("crypt") { 3 } else { 1 }),
        _ => std::process::exit(1),
    }
}

/// "bergfried-icapd -fingerprint": of a document on standard input
pub fn fingerprint_process(name: &str) -> ! {
    let mut data = Vec::new();
    let _ = io::stdin().read_to_end(&mut data);
    let mut pieces = Pieces::default();
    content(&mut pieces, name, &data, 0);
    let text = pieces.list.iter().map(|x| x.text.as_str()).collect::<Vec<_>>().join("\n");
    let answer = match fingerprint(&text) {
        Some(x) => serde_json::json!({"print": x, "words": text.split_whitespace().count()}),
        None if !pieces.locked.is_empty() => serde_json::json!({"error": "the file is encrypted or damaged"}),
        None => serde_json::json!({"error": "no text found, a scanned document?"}),
    };
    println!("{answer}");
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(kind: &str, text: &str) -> usize {
        let mut seen = HashSet::new();
        find(kind, text, &mut seen);
        seen.len()
    }

    #[test]
    fn numbers() {
        for (kind, text, n) in [
            ("iban", "DE89 3704 0044 0532 0130 00 und danach Text", 1), ("iban", "de89370400440532013000", 1), ("iban", "DE89370400440532013001", 0),
            ("iban", "GB82WEST12345698765432, FR1420041010050500013M02606", 2), ("iban", "XX89370400440532013000", 0),
            ("iban", "AT61 1904 3002 3457 3201 AT61 1904 3002 3457 3201", 1), ("iban", "NL91-ABNA-0417-1643-00", 1),
            ("card", "4111 1111 1111 1111", 1), ("card", "4111-1111-1111-1112", 0), ("card", "378282246310005.", 1), ("card", "5555555555554444, x", 1),
            ("card", "94111111111111111", 0), ("card", "4111111111111111.5", 0), ("card", "id-4111111111111111", 0), ("card", "0000000000000000", 0),
            ("card", "2223003122003222", 1),
            ("taxid", "Steuer-ID: 86 095 742 719", 1), ("taxid", "86095742719", 0), ("taxid", "Steuer-ID: 86095742718", 0),
            ("pension", "RVNR 65 070649 C 003", 0), ("pension", "15070649C103", 1), ("pension", "15070649C104", 0),
            ("secret", "x -----BEGIN RSA PRIVATE KEY----- y", 1), ("secret", "-----BEGIN PUBLIC KEY-----", 0), ("secret", "AKIAIOSFODNN7EXAMPLE", 1),
        ] {
            assert_eq!(kinds(kind, text), n, "{kind} {text}");
        }
    }

    fn check(rule: &str, kind: &str, body: &[u8]) -> Vec<Finding> {
        let dlp = Dlp::parse(&format!(r#"{{"rules": [{rule}]}}"#), "").unwrap();
        let mut head = Head { start: String::new(), fields: vec![] };
        head.set("Content-Type", kind);
        dlp.check("192.168.1.5".parse().unwrap(), "upload.example", &head, "/up/list.csv?x", body)
    }

    #[test]
    fn rules() {
        let iban = r#"{"name": "Banks", "block": true, "kinds": ["iban", "card"], "count": 2}"#;
        assert!(check(iban, "text/plain", b"DE89370400440532013000").is_empty());
        let found = check(iban, "text/plain", b"DE89370400440532013000 4111111111111111");
        assert_eq!(found, [Finding { rule: "Banks".into(), block: true, what: "1 IBAN, 1 card number".into(), file: "list.csv".into() }]);
        assert_eq!(check(iban, "application/x-www-form-urlencoded", b"a=DE89+3704+0044+0532+0130+00&b=4111%201111%201111%201111").len(), 1);
        let words = r#"{"name": "W", "words": ["Projekt Titan", "VS-NfD"], "patterns": ["KD-[0-9]{6}"]}"#;
        assert_eq!(check(words, "text/plain", "Das PROJEKT\n Titan".as_bytes()).len(), 1);
        assert!(check(words, "text/plain", b"Projekt Titanic").is_empty());
        assert_eq!(check(words, "application/json", br#"{"t":"{\"x\":\"Projekt\\u0020Titan\"}"}"#).len(), 1);
        assert_eq!(check(words, "application/json", br#"{"t":"nr kd-123456"}"#)[0].what, "1 own pattern");
    }

    #[test]
    fn who_and_where() {
        let dlp = Dlp::parse(r#"{"rules": [{"name": "a", "clients": ["192.168.1.0/24"], "clients_exempt": ["192.168.1.9"], "allowed": ["bank.example"]}]}"#, "").unwrap();
        let wanted = |c: &str, h| dlp.wanted(c.parse().unwrap(), h);
        assert!(wanted("192.168.1.5", "x.example") && wanted("::ffff:192.168.1.5", "notbank.example"));
        assert!(!wanted("192.168.1.9", "x.example") && !wanted("192.168.2.1", "x.example") && !wanted("192.168.1.5", "www.bank.example"));
    }

    #[test]
    fn users() {
        let rules = r#"{"rules": [{"id": "r1", "users": true, "users_exempt": true, "clients_exempt": ["10.0.0.9"]}]}"#;
        let check = |members: &str, c: &str| Dlp::parse(rules, members).unwrap().wanted(c.parse().unwrap(), "x.example");
        let members = r#"{"r1": {"users": ["10.0.0.0/30", "10.0.0.9/32", "fd00::1/128"], "users_exempt": ["10.0.0.2/32"], "notes": []}, "r2": {}}"#;
        assert!(check(members, "10.0.0.1") && check(members, "fd00::1") && check(members, "::ffff:10.0.0.1"));
        assert!(!check(members, "10.0.0.2") && !check(members, "10.0.0.7") && !check(members, "10.0.0.9"));
        assert!(!check("", "10.0.0.1") && !check("broken", "10.0.0.1"));
        // everybody but some: who is not known is checked
        let all = r#"{"rules": [{"id": "r1", "users_exempt": true}]}"#;
        assert!(Dlp::parse(all, "").unwrap().wanted("10.0.0.2".parse().unwrap(), "x") && !Dlp::parse(all, members).unwrap().wanted("10.0.0.2".parse().unwrap(), "x"));
    }

    #[test]
    fn documents() {
        let text: String = (0..400).map(|i| format!("word{} ", i * 7919 % 1000)).collect();
        let print = fingerprint(&text).unwrap();
        let rule = format!(r#"{{"name": "D", "block": true, "share": 20, "documents": [{{"name": "Plan", "print": "{print}"}}]}}"#);
        let half: String = text.split_inclusive(' ').take(200).map(|x| x.to_uppercase()).collect();
        let found = check(&rule, "text/plain", format!("before {half} after").as_bytes());
        assert_eq!(found[0].what, "49 % of the document Plan");
        let small: String = text.split_inclusive(' ').take(40).collect();
        assert!(check(&rule, "text/plain", small.as_bytes()).is_empty());
        assert!(fingerprint("too few words").is_none() && read_print("4:%%").is_none());
        // long documents
        let long: String = (0..60_000u64).map(|i| format!("w{} ", i.wrapping_mul(2_654_435_761) % 99_991)).collect();
        let print = fingerprint(&long).unwrap();
        assert!(print.len() < 25_000 && !print.starts_with("1:"));
        let (m, set) = read_print(&print).unwrap();
        assert_eq!(share(&long, m, &set), Some(100));
        let tenth: String = long.split_inclusive(' ').skip(30_000).take(6_000).collect();
        assert!((7..14).contains(&share(&tenth, m, &set).unwrap()));
    }

    #[test]
    fn base64() {
        for x in [&b"a"[..], b"ab", b"abc", b"abcd"] {
            assert_eq!(decode64(encode64(x).as_bytes()).unwrap(), x);
        }
        let inner = encode64("Projekt Titan ist geheim. ".repeat(10).as_bytes());
        let rule = r#"{"name": "W", "words": ["Projekt Titan"]}"#;
        assert_eq!(check(rule, "application/json", format!(r#"{{"file":"{inner}"}}"#).as_bytes()).len(), 1);
    }

    #[test]
    fn broken_input() {
        // nothing here may panic
        let rule = r#"{"name": "W", "kinds": ["iban", "card", "taxid", "pension", "secret", "encrypted"], "words": ["x"]}"#;
        for x in [&b"PK\x03\x04"[..], b"PK\x03\x04aaaaaaaaaaaaaaaaaaaaPK\x05\x06", b"PK\x03\x04PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\xff\xff\xff\xff\0\0", b"\x1f\x8b\x08\x00",
                  b"\xff\xfea", b"\xd0\xcf\x11\xe0", b"<a", b"{\"\\", b"{\"\\u12", b"%", b"a=%4", b"\xc3\xa4\xc3", "äöü 86 095 742 719 ß".as_bytes()] {
            for kind in ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=", "multipart/form-data; boundary=a"] {
                check(rule, kind, x);
            }
        }
    }
}
