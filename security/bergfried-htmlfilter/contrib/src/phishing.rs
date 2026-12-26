//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Fake sign-in pages: lists only know what somebody has reported. A page that asks for a password, a card or the
//! words of a wallet, claims to be from a well-known brand and is not at an address of this brand is suspicious
//! without any list. Every sign alone is harmless, see `Catalog::judge`.
//!
//! Nothing is sent anywhere, only the name of the site and of the brand is logged.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// this much of a page is looked at
pub const MAX_PAGE: usize = 1024 * 1024;
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// how long the script in a page may take to find a password field
const WAIT: Duration = Duration::from_secs(1800);
const MAX_ENTRIES: usize = 5000;
const ENOUGH: u32 = 70;
/// brands whose software also runs at other people's addresses need one more sign
const ENOUGH_HOSTED: u32 = 85;
const SECRET: u32 = 30;
/// everybody can put pictures there, although the name belongs to a brand
const SHARED: [&str; 4] = ["googleusercontent.com", "storage.googleapis.com", "ggpht.com", "bp.blogspot.com"];
/// web space where the page is behind the slash and not in the name
const PATHS: [&str; 3] = ["sites.google.com", "ipfs.io", "cloudflare-ipfs.com"];

#[derive(Default, Clone, Copy, PartialEq, Debug, Hash, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    Report,
    Warn,
    Block,
}

#[derive(Default, Clone, Debug, Hash, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    pub catalog: String,
    /// own brands: name and genuine domains
    pub own: Vec<(String, Vec<String>)>,
}

#[derive(serde::Deserialize, Clone)]
struct Brand {
    name: String,
    /// how it calls itself in the title
    words: Vec<String>,
    /// parts of names of servers that only make sense for this brand
    hosts: Vec<String>,
    domains: Vec<String>,
    /// runs at the addresses of others, too: software for mail, savings banks
    #[serde(default)]
    hosted: bool,
    /// also an ordinary word: "apple pie"
    #[serde(default)]
    common: bool,
}

#[derive(serde::Deserialize, Default)]
struct File {
    brands: Vec<Brand>,
    hosters: Vec<String>,
    generic: Vec<String>,
}

#[derive(Default)]
pub struct Catalog {
    pub mode: Mode,
    brands: Vec<Brand>,
    hosters: Vec<String>,
    /// words that say nothing in a title: "sign in to your account"
    generic: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub brand: String,
    pub signs: Vec<&'static str>,
    /// asks for something secret already now; otherwise a script may still add it
    pub secret: bool,
}

impl Finding {
    pub fn text(&self) -> String {
        format!("fake page of {}? {}", self.brand, self.signs.join(", "))
    }
}

fn below(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain).is_some_and(|x| x.is_empty() || x.ends_with('.'))
}

/// lower case, without accents, invisible characters and Cyrillic or Greek letters that look like ours
fn fold(text: &str) -> String {
    text.chars().filter_map(|c| Some(match c {
        '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}' | '\u{ad}' => return None,
        'а' | 'А' | 'α' | 'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'Ä' | 'ā' | 'ą' => 'a',
        'е' | 'Е' | 'ё' | 'è' | 'é' | 'ê' | 'ë' | 'É' | 'ē' | 'ę' => 'e',
        'о' | 'О' | 'ο' | 'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'Ö' | 'ō' | 'ő' | 'ø' => 'o',
        'р' | 'Р' | 'ρ' => 'p',
        'с' | 'С' | 'ç' => 'c',
        'х' | 'Х' => 'x',
        'у' | 'У' => 'y',
        'і' | 'І' | 'ι' | 'ì' | 'í' | 'î' | 'ï' | 'ı' | 'ī' => 'i',
        'ѕ' => 's',
        'ԁ' => 'd',
        'М' | 'м' => 'm',
        'Т' | 'т' => 't',
        'В' => 'b',
        'Н' => 'h',
        'К' | 'к' => 'k',
        'ù' | 'ú' | 'û' | 'ü' | 'Ü' | 'ū' => 'u',
        'ñ' => 'n',
        _ => c.to_ascii_lowercase(),
    })).collect()
}

fn entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        result.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.bytes().take(12).position(|x| x == b';');
        let decoded = end.and_then(|end| match &rest[1..end] {
            "amp" => Some('&'),
            "nbsp" => Some(' '),
            "quot" => Some('"'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            x if x.len() > 4 && x.is_ascii() && ["acute", "grave", "uml", "circ", "tilde", "cedil"].iter().any(|y| x.ends_with(y)) => x.chars().next(),
            // dashes, accents: of no importance here
            x if x.len() > 1 && x.bytes().all(|x| x.is_ascii_alphabetic()) => Some(' '),
            x => x.strip_prefix('#').and_then(|x| match x.strip_prefix(['x', 'X']) {
                Some(x) => u32::from_str_radix(x, 16).ok(),
                None => x.parse().ok(),
            }).and_then(char::from_u32),
        });
        match (decoded, end) {
            (Some(c), Some(end)) => {
                result.push(c);
                rest = &rest[end + 1..];
            }
            _ => {
                result.push('&');
                rest = &rest[1..];
            }
        }
    }
    result + rest
}

fn words(text: &str) -> Vec<String> {
    fold(&entities(text)).split(|c: char| !(c.is_alphanumeric() || c == '&' || c == '+')).filter(|x| !x.is_empty() && *x != "&").map(str::to_string).collect()
}

/// where these words stand in the text, one after the other
fn position(text: &[String], wanted: &[String]) -> Option<usize> {
    if wanted.is_empty() {
        return None;
    }
    text.windows(wanted.len()).position(|x| x == wanted)
}

/// what a page shows of itself, read from its tags without building a tree
#[derive(Default, Debug)]
struct Page {
    titles: Vec<String>,
    /// servers of the small picture in the tab
    icons: Vec<String>,
    /// servers and descriptions of pictures
    pictures: Vec<String>,
    labels: Vec<String>,
    secret: bool,
    /// sends what is entered to a chat of the thief
    chat: bool,
}

fn attributes(tag: &str) -> Vec<(String, String)> {
    let (bytes, mut i, mut result) = (tag.as_bytes(), 0, Vec::new());
    let space = |c: u8| c.is_ascii_whitespace() || c == b'/';
    while i < bytes.len() && result.len() < 40 {
        while i < bytes.len() && space(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !space(bytes[i]) && bytes[i] != b'=' {
            i += 1;
        }
        let name = tag[start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if bytes.get(i) == Some(&b'=') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let quote = bytes.get(i).copied().filter(|x| matches!(x, b'"' | b'\''));
            let start = if quote.is_some() { i + 1 } else { i };
            i = start;
            while i < bytes.len() && quote.map_or(!bytes[i].is_ascii_whitespace(), |q| bytes[i] != q) {
                i += 1;
            }
            value = &tag[start..i];
            if quote.is_some() {
                i += 1;
            }
        } else if name.is_empty() {
            i += 1;
        }
        if !name.is_empty() {
            result.push((name, value.to_string()));
        }
    }
    result
}

/// name of the server of an absolute address
fn server(address: &str) -> Option<String> {
    let address = entities(address.trim());
    let rest = address.split_once("//").filter(|(x, _)| matches!(x.to_ascii_lowercase().as_str(), "" | "http:" | "https:"))?.1;
    let host = rest.split(['/', '?', '#', ':']).next()?.to_ascii_lowercase();
    (host.contains('.')).then_some(host)
}

fn find(text: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    text.get(from..)?.windows(needle.len()).position(|x| x.eq_ignore_ascii_case(needle)).map(|x| x + from)
}

fn read(html: &[u8]) -> Page {
    let mut page = Page::default();
    let html = &html[..html.len().min(MAX_PAGE)];
    page.chat = find(html, 0, b"api.telegram.org/bot").is_some();
    // end of the drawing we are in, and whether another one can end at all
    let (mut drawing, mut ends, mut named) = (0, true, false);
    let mut i = 0;
    while let Some(start) = html[i..].iter().position(|x| *x == b'<').map(|x| x + i) {
        i = start + 1;
        if html[i..].starts_with(b"!--") {
            i = find(html, i, b"-->").map_or(html.len(), |x| x + 3);
            continue;
        }
        let size = html[i..].iter().take(12).take_while(|x| x.is_ascii_alphanumeric()).count();
        if size == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&html[i..i + size]).to_ascii_lowercase();
        let mut quote = None;
        let end = html[i..].iter().take(200_000).position(|&c| match quote {
            Some(q) if q == c => { quote = None; false }
            Some(_) => false,
            None if c == b'"' || c == b'\'' => { quote = Some(c); false }
            None => c == b'>',
        }).map_or(html.len(), |x| x + i);
        let tag = &html[i + size..end];
        i = (end + 1).min(html.len());
        let has = |attributes: &[(String, String)], name: &str| attributes.iter().find(|x| x.0 == name).map(|x| x.1.clone()).unwrap_or_default();
        match name.as_str() {
            "script" | "style" | "template" | "noscript" if name != "noscript" => {
                i = find(html, i, format!("</{name}").as_bytes()).unwrap_or(html.len());
            }
            // only its titles do not count: everything else in it works like outside
            "svg" if ends && i >= drawing => {
                let end = find(html, i, b"</svg");
                ends = end.is_some();
                drawing = end.unwrap_or(0);
            }
            "title" => {
                let stop = find(html, i, b"</title").unwrap_or(html.len()).min(i + 1000);
                // the title of a drawing: a link to Facebook at the bottom of a page has one. Of several the browser shows the first
                if i >= drawing && !named {
                    named = true;
                    page.titles.push(String::from_utf8_lossy(&html[i..stop]).into_owned());
                }
                i = stop;
            }
            "meta" => {
                let all = attributes(&String::from_utf8_lossy(tag));
                let kind = (has(&all, "property") + &has(&all, "name")).to_ascii_lowercase();
                if matches!(kind.as_str(), "og:site_name" | "og:title" | "application-name" | "twitter:title") {
                    page.titles.push(has(&all, "content"));
                }
            }
            "link" => {
                let all = attributes(&String::from_utf8_lossy(tag));
                if has(&all, "rel").to_ascii_lowercase().contains("icon") {
                    page.icons.extend(server(&has(&all, "href")));
                }
            }
            "img" | "image" => {
                let all = attributes(&String::from_utf8_lossy(tag));
                page.pictures.extend(server(&has(&all, "src")));
                page.labels.push(has(&all, "alt"));
            }
            "input" | "textarea" => {
                let all = attributes(&String::from_utf8_lossy(tag));
                page.secret |= secret(&all);
            }
            _ => {}
        }
    }
    page
}

/// a field for a password, a card or the words of a wallet?
fn secret(attributes: &[(String, String)]) -> bool {
    attributes.iter().any(|(name, value)| {
        let value = fold(value);
        match name.as_str() {
            "type" => value == "password",
            "autocomplete" => value.contains("password") || value.contains("cc-number") || value.contains("cc-csc"),
            "name" | "id" | "placeholder" | "aria-label" => {
                let short: String = value.chars().filter(|x| x.is_ascii_alphanumeric()).collect();
                SECRETS.iter().any(|x| short.contains(x))
                    && !HARMLESS.iter().any(|x| short.contains(x))
            }
            _ => false,
        }
    })
}

impl Catalog {
    pub fn load(settings: &Settings) -> Catalog {
        if settings.mode == Mode::Off {
            return Catalog::default();
        }
        let file: File = std::fs::read_to_string(&settings.catalog).map_err(|e| e.to_string())
            .and_then(|x| serde_json::from_str(&x).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| {
                eprintln!("{}: {e}", settings.catalog);
                File::default()
            });
        let own = settings.own.iter().map(|(name, domains)| Brand {
            name: name.clone(),
            words: vec![name.clone()],
            hosts: Some(words(name).concat()).filter(|x| x.len() > 3).into_iter().collect(),
            domains: domains.iter().map(|x| x.to_ascii_lowercase()).collect(),
            hosted: false,
            common: false,
        });
        Catalog { mode: settings.mode, brands: own.chain(file.brands).collect(), hosters: file.hosters, generic: file.generic.into_iter().collect() }
    }

    pub fn count(&self) -> usize {
        self.brands.len()
    }

    pub fn active(&self) -> bool {
        !self.brands.is_empty()
    }

    /// everybody can put a page there
    fn hosted(&self, host: &str) -> bool {
        // the start page of a hoster is its own
        self.hosters.iter().any(|x| below(host, x) && (PATHS.contains(&x.as_str()) || host.strip_prefix("www.").unwrap_or(host) != x))
    }

    /// is the whole server suspicious before anything of the page is known? Its pages are held back until they are judged
    pub fn suspicious(&self, host: &str) -> bool {
        self.active() && !self.genuine(host) && (self.hosted(host) || host.parse::<IpAddr>().is_ok_and(|x| public(&x)) || self.brands.iter().any(|x| imitates(host, x)))
    }

    /// the address of a brand, nothing to look for
    pub fn genuine(&self, host: &str) -> bool {
        !self.hosted(host) && self.brands.iter().any(|x| x.domains.iter().any(|d| below(host, d)))
    }

    /// Everything that speaks for a fake is added up. A finding without a secret field is one that would be enough with it.
    pub fn judge(&self, host: &str, html: &[u8]) -> Option<Finding> {
        if !self.active() || self.genuine(host) || !host.contains('.') {
            return None;
        }
        // devices in the own network
        if host.parse::<IpAddr>().is_ok_and(|x| !public(&x)) {
            return None;
        }
        let page = read(html);
        let titles: Vec<Vec<String>> = page.titles.iter().map(|x| words(x)).filter(|x| !x.is_empty()).collect();
        let labels: Vec<Vec<String>> = page.labels.iter().map(|x| words(x)).collect();
        let mut best: Option<(u32, Finding)> = None;
        for brand in &self.brands {
            let (mut score, mut signs) = (0, Vec::new());
            let names: Vec<Vec<String>> = brand.words.iter().map(|x| words(x)).collect();
            let mut title = 0;
            for text in &titles {
                for name in &names {
                    if let Some(at) = position(text, name) {
                        let others = text.iter().enumerate().filter(|(i, x)| !(at..at + name.len()).contains(i) && !x.bytes().all(|x| x.is_ascii_digit()) && !self.generic.contains(*x)
                            && !names.iter().any(|n| n.contains(x))).count();
                        title = title.max(if others == 0 { 40 } else if brand.common { 0 } else { 15 });
                    }
                }
            }
            if title > 0 {
                score += title;
                signs.push("title");
            }
            if page.icons.iter().any(|x| shows(x, brand)) {
                score += 30;
                signs.push("icon of the brand");
            }
            if !brand.hosted && (page.pictures.iter().any(|x| shows(x, brand)) || labels.iter().any(|x| names.iter().any(|n| x.len() <= n.len() + 1 && position(x, n).is_some()))) {
                score += 15;
                signs.push("picture of the brand");
            }
            let imitated = imitates(host, brand);
            if score == 0 && !imitated {
                continue;
            }
            if imitated {
                score += 35;
                signs.push("name of the server");
            }
            if self.hosted(host) {
                score += 25;
                signs.push("free web space");
            } else if host.parse::<IpAddr>().is_ok() && !brand.hosted {
                score += 20;
                signs.push("server without a name");
            }
            if page.chat {
                score += 40;
                signs.push("sends to a chat");
            }
            if page.secret {
                signs.push("asks for secrets");
            }
            // the server alone is not enough, the page has to claim something, too
            let claims = title > 0 || signs.contains(&"icon of the brand") || signs.contains(&"picture of the brand");
            let enough = if brand.hosted { ENOUGH_HOSTED } else { ENOUGH };
            if claims && score + SECRET >= enough && best.as_ref().is_none_or(|x| score > x.0) {
                best = Some((score, Finding { brand: brand.name.clone(), signs, secret: page.secret }));
            }
        }
        best.map(|x| x.1)
    }
}

/// a picture from a server of the brand
fn shows(server: &str, brand: &Brand) -> bool {
    brand.domains.iter().any(|d| below(server, d)) && !SHARED.iter().any(|x| below(server, x))
}

fn public(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(x) => !(x.is_private() || x.is_loopback() || x.is_link_local() || x.octets()[0] == 100 && x.octets()[1] & 0xc0 == 64),
        IpAddr::V6(x) => !(x.is_loopback() || x.segments()[0] & 0xfe00 == 0xfc00 || x.segments()[0] & 0xffc0 == 0xfe80),
    }
}

/// "paypal-login.example", "login.microsoft.example": the name of the brand in the name of a foreign server
fn imitates(host: &str, brand: &Brand) -> bool {
    brand.hosts.iter().any(|word| {
        if word.contains('-') || word.len() > 5 {
            return host.contains(word.as_str());
        }
        host.split(['.', '-']).any(|x| x == word || word.len() > 4 && x.contains(word.as_str()))
    })
}

/// "/a/b/login.php" -> "/a/b/"
fn folder(path: &str) -> &str {
    let path = path.split(['?', '#']).next().unwrap_or("");
    &path[..path.rfind('/').map_or(0, |x| x + 1)]
}

struct Fake {
    finding: Finding,
    /// "/" for servers that are suspicious as a whole; a normal site may have been broken into
    folder: String,
    since: Instant,
    /// only the page that is shown instead knows it
    key: String,
}

/// what was found, and who wanted to go on anyway
#[derive(Default)]
pub struct Memory {
    fakes: Mutex<HashMap<String, Fake>>,
    /// pages that lack only the secret field, a script tells when it appears
    pending: Mutex<HashMap<(IpAddr, String), (Finding, String, Instant)>>,
    trusted: Mutex<HashMap<(IpAddr, String), Instant>>,
}

fn key() -> String {
    use std::hash::{BuildHasher, Hasher};
    (0..2).map(|_| format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish())).collect()
}

fn room<K: Clone + Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>, since: impl Fn(&V) -> Instant, keep: Duration) {
    if map.len() >= MAX_ENTRIES {
        map.retain(|_, x| since(x).elapsed() < keep);
        if map.len() >= MAX_ENTRIES {
            map.clear();
        }
    }
}

impl Memory {
    pub fn remember(&self, catalog: &Catalog, host: &str, path: &str, finding: Finding) {
        let mut fakes = self.fakes.lock().unwrap();
        room(&mut fakes, |x| x.since, KEEP);
        let folder = if catalog.suspicious(host) { "/".into() } else { folder(path).to_string() };
        let key = fakes.get(host).map_or_else(key, |x| x.key.clone());
        fakes.insert(host.into(), Fake { finding, folder, since: Instant::now(), key });
    }

    pub fn wait_for(&self, client: IpAddr, host: &str, path: &str, finding: Finding) {
        let mut pending = self.pending.lock().unwrap();
        room(&mut pending, |x| x.2, WAIT);
        pending.insert((client, host.into()), (finding, path.into(), Instant::now()));
    }

    /// the script has found the field: (finding, path of the page). Pages can only accuse themselves
    pub fn appeared(&self, client: IpAddr, host: &str) -> Option<(Finding, String)> {
        let (mut finding, path, since) = self.pending.lock().unwrap().remove(&(client, host.to_string()))?;
        finding.secret = true;
        finding.signs.push("asks for secrets");
        (since.elapsed() < WAIT).then_some((finding, path))
    }

    /// :return: (finding, key to go on) when this address belongs to a fake page
    pub fn known(&self, client: IpAddr, host: &str, path: &str) -> Option<(Finding, String)> {
        let found = self.fakes.lock().unwrap().get(host).filter(|x| x.since.elapsed() < KEEP && (x.folder == "/" || path.starts_with(&x.folder))).map(|x| (x.finding.clone(), x.key.clone()))?;
        (!self.trusts(client, host)).then_some(found)
    }

    pub fn trusts(&self, client: IpAddr, host: &str) -> bool {
        self.trusted.lock().unwrap().get(&(client, host.to_string())).is_some_and(|x| x.elapsed() < KEEP)
    }

    /// somebody wants to see the page nevertheless
    pub fn trust(&self, client: IpAddr, host: &str, key: &str) -> Option<Finding> {
        let finding = self.fakes.lock().unwrap().get(host).filter(|x| x.key == key)?.finding.clone();
        let mut trusted = self.trusted.lock().unwrap();
        room(&mut trusted, |x| *x, KEEP);
        trusted.insert((client, host.into()), Instant::now());
        Some(finding)
    }
}

/// parts of the names of fields that ask for a secret, and what makes them harmless again
const SECRETS: [&str; 12] = ["password", "passwort", "kennwort", "passwd", "cardnumber", "kartennummer", "cvv", "seedphrase", "recoveryphrase", "secretphrase", "mnemonic", "privatekey"];
const HARMLESS: [&str; 3] = ["reset", "forgot", "hint"];

/// Tells when a field for a secret appears, pages built by scripts have it only later. The same rules as in secret().
pub fn script(address: &str) -> String {
    SCRIPT.replace("ADDRESS", address).replace("SECRETS", &SECRETS.join("|")).replace("HARMLESS", &HARMLESS.join("|"))
}

const SCRIPT: &str = r#"(function(){
var done=0,yes=/SECRETS/,no=/HARMLESS/,wait=0;
function text(x,n){return String(x.getAttribute(n)||'').toLowerCase()}
function secret(x){
if(text(x,'type')==='password'||/password|cc-number|cc-csc/.test(text(x,'autocomplete')))return true;
return ['name','id','placeholder','aria-label'].some(function(n){var v=text(x,n).replace(/[^a-z0-9]/g,'');return yes.test(v)&&!no.test(v)})}
function look(){
wait=0;if(done||!Array.prototype.some.call(document.querySelectorAll('input,textarea'),secret))return;
done=1;watch.disconnect();
fetch('ADDRESS',{method:'POST',credentials:'omit'}).then(function(r){if(r.status===205)location.reload()}).catch(function(){})}
var watch=new MutationObserver(function(){if(!wait)wait=setTimeout(look,50)});
watch.observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['type','name','id','placeholder','autocomplete','aria-label']});
look()})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Catalog {
        Catalog::load(&Settings { mode: Mode::Warn, catalog: concat!(env!("CARGO_MANIFEST_DIR"), "/../src/opnsense/data/bergfried/htmlfilter/brands.json").into(),
                                  own: vec![("Muster GmbH".into(), vec!["muster.example".into()])] })
    }

    fn check(host: &str, html: &str) -> Option<(String, bool)> {
        catalog().judge(host, html.as_bytes()).map(|x| (x.brand, x.secret))
    }

    const PASSWORD: &str = "<form><input name=u><input type='password' name=p></form>";

    #[test]
    fn fakes() {
        for (host, html, brand) in [
            ("secure-login.pages.dev", "<!doctype html><title>Sign in to your Microsoft account</title>", "Microsoft"),
            ("cheap-shoes.example", "<title>Microsoft - Anmelden</title>", "Microsoft"),
            ("x7.vercel.app", "<html><head><link rel='shortcut icon' href=\"https://www.paypal.com/favicon.ico\"><title>Welcome</title>", "PayPal"),
            ("paypal-konto.example", "<title>PayPal: Sicherheitsprüfung Ihrer Daten</title>", "PayPal"),
            ("a.pages.dev", "<title>Sp\u{200b}arka&#115;se &ndash; Online-Banking</title><img alt='Sparkasse'>", "Sparkasse"),
            ("b.example", "<TITLE>\n Micrоsоft 365 </TITLE>", "Microsoft"),
            ("203.0.113.7", "<title>Outlook Web App</title>", ""),
            ("owa.pages.dev", "<title>Outlook</title><img src=//outlook.office365.com/x.png>", "Outlook"),
            ("konto.example", "<title>Muster GmbH Login</title>", "Muster GmbH"),
            ("dhl-paket-de.example", "<title>DHL Sendungsverfolgung</title>", "DHL"),
            ("m.pages.dev", "<title>Meta for Business | Page Appeal</title>", "Facebook"),
            ("k.vercel.app", "<title>KuCōin Login</title>", "KuCoin"),
            ("sites.google.com", "<title>Google Drive - Sign in</title>", "Google"),
        ] {
            assert_eq!(check(host, &format!("{html}{PASSWORD}")).map(|x| x.0).unwrap_or_default(), brand, "{host}");
        }
        // other secrets
        assert_eq!(check("t.pages.dev", "<title>Trezor Suite</title><textarea placeholder='Enter your recovery phrase'>"), Some(("Trezor".into(), true)));
        // a drawing around the page, one that does not end: no way to hide
        for html in ["<title>Netflix</title><svg><foreignObject>", "<svg><title>x</title></svg><title>Netflix</title>", "<svg><title>Netflix</title>"] {
            assert_eq!(check("t.pages.dev", &format!("{html}{PASSWORD}")), Some(("Netflix".into(), true)), "{html}");
        }
        assert!(check("ipfs.io", "<title>Netflix</title>").is_some());
        assert_eq!(check("t.pages.dev", "<title>Netflix</title><input autocomplete=cc-number>"), Some(("Netflix".into(), true)));
        // the field comes later from a script
        assert_eq!(check("t.pages.dev", "<title>Netflix</title><div id=root></div><script>x='<input type=password>'</script>"), Some(("Netflix".into(), false)));
        assert_eq!(check("r.example", &format!("<title>DHL Paket: Ihre Lieferung wartet auf Freigabe</title><script>fetch('https://api.telegram.org/bot1:2/sendMessage')</script>{PASSWORD}")).unwrap().0, "DHL");
    }

    #[test]
    fn genuine_and_harmless() {
        for (host, html) in [
            ("login.microsoftonline.com", "<title>Sign in to your account - Microsoft</title>"),
            ("www.paypal.com", "<title>PayPal</title>"),
            ("www.stadtsparkasse.example", "<title>Willkommen</title>"),
            // software that runs everywhere
            ("mail.company.example", "<title>Outlook</title>"),
            ("webmail.company.example", "<title>Roundcube Webmail</title>"),
            ("www.sparkasse-musterstadt.example", "<title>Sparkasse Musterstadt - Online-Banking</title><img alt='Sparkasse'>"),
            // writing about a brand
            ("www.news.example", "<title>Microsoft plans new Windows version for next year | News</title><img src=https://www.microsoft.com/a.png>"),
            ("shop.example", "<title>My account - Shop</title><img alt=PayPal src=https://www.paypalobjects.com/x.png><img alt=Visa><button>Sign in with Google</button>"),
            ("forum.example", "<title>Steam Deck Forum - Login</title>"),
            ("blog.example", "<title>How to sign in to Google Drive - Blog</title>"),
            // drawings of links at the bottom of a page
            ("magazine.example", "<title>The Magazine - Sign in</title><svg role=img><title>Facebook</title><path d='M0'/></svg><svg><title>X</title></svg>"),
            ("shop.example", "<title>Shop</title><button><svg viewBox='0 0 1 1'><title>Google</title></svg></button>"),
            ("standards.example", "<title>Standards</title><symbol><title>Facebook</title></symbol>"),
            ("dns.google", "<title>Google Public DNS</title>"),
            // the start page of a hoster, and pictures that anybody can put on a server of Google
            ("www.duckdns.org", "<title>Duck DNS</title><img alt=PayPal>"),
            ("store.example", "<title>Store</title><link rel=icon href=https://storage.googleapis.com/a.png><img src=https://lh3.googleusercontent.com/b>"),
            ("app.pages.dev", "<title>My little app</title>"),
            ("apple-pie.example", "<title>Apple Pie Recipes</title>"),
            ("192.168.1.1", "<title>Microsoft</title>"), ("localhost", "<title>Microsoft</title>"),
        ] {
            assert_eq!(check(host, &format!("{html}{PASSWORD}")), None, "{host}");
        }
        assert_eq!(check("x.pages.dev", ""), None);
        assert!(!catalog().suspicious("www.google.com") && catalog().suspicious("sites.google.com") && catalog().suspicious("a.b.pages.dev") && catalog().suspicious("secure-paypal.example"));
        assert!(!catalog().suspicious("www.example.org") && !catalog().suspicious("backups.example") && !catalog().suspicious("applied.example"));
        assert!(!Catalog::load(&Settings::default()).active());
    }

    #[test]
    fn hostile_pages() {
        let catalog = catalog();
        for html in [&b"<"[..], b"<title", b"<title>", b"<!--", b"<input type=", b"<input type='", b"<a \xff\xfe=\xff>", b"<title>&#xffffffff;&#;&", b"<img src=http://>", "<title>ü&ü;ä</title><input nämé='ü".as_bytes()] {
            for i in 0..=html.len() {
                let _ = catalog.judge("a.pages.dev", &html[..i]);
            }
        }
        // no page may take long, whatever is in it
        for piece in ["<", "<a ", "<title>", "<!--", "<input x='", "&", "<script>", "< title>microsoft"] {
            let text = piece.repeat(MAX_PAGE / piece.len());
            let started = Instant::now();
            let _ = catalog.judge("a.pages.dev", text.as_bytes());
            assert!(started.elapsed() < Duration::from_secs(3), "{piece} {:?}", started.elapsed());
        }
    }

    /// the script and the filter have to agree, tried with a real interpreter
    #[test]
    fn script_agrees() {
        let fields = ["<input type=password>", "<input TYPE='text' name='pass-word'>", "<textarea placeholder='Enter your Recovery Phrase'>", "<input name=privateKey>", "<input autocomplete='cc-number'>", "<input id=CVV>",
                      "<input name=user>", "<textarea name=message>", "<input name='forgot-password'>", "<input type=search placeholder='Search'>", "<input autocomplete='current-password'>"];
        let list: Vec<serde_json::Value> = fields.iter().map(|x| {
            let tag = x.trim_start_matches("<input").trim_start_matches("<textarea").trim_end_matches('>');
            attributes(tag).into_iter().map(|(k, v)| (k, serde_json::Value::from(v))).collect::<serde_json::Map<_, _>>().into()
        }).collect();
        let code = format!("var fields={},sent=0,now=[];var document={{documentElement:1,querySelectorAll:function(){{return now}}}},location={{}};function MutationObserver(f){{this.observe=function(){{}};this.disconnect=function(){{}}}}\
            function fetch(){{sent=1;return {{then:function(){{return {{catch:function(){{}}}}}}}}}}var result=fields.map(function(x){{sent=0;now=[{{getAttribute:function(n){{return n in x?x[n]:null}}}}];{}return sent}});console.log(JSON.stringify(result))", serde_json::json!(list), script("/x/form"));
        let expected: Vec<u8> = fields.iter().map(|x| u8::from(read(x.as_bytes()).secret)).collect();
        assert_eq!(expected, [1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1]);
        match std::process::Command::new("node").args(["-e", &code]).output() {
            Ok(x) => assert_eq!(String::from_utf8_lossy(&x.stdout).trim(), serde_json::json!(expected).to_string(), "{}", String::from_utf8_lossy(&x.stderr)),
            Err(_) => eprintln!("no node here, the script was not tried"),
        }
    }

    #[test]
    fn memory() {
        let (memory, catalog) = (Memory::default(), catalog());
        let (one, two): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let finding = catalog.judge("a.pages.dev", format!("<title>Netflix</title>{PASSWORD}").as_bytes()).unwrap();
        memory.remember(&catalog, "a.pages.dev", "/x/login", finding.clone());
        let (_, key) = memory.known(one, "a.pages.dev", "/other").unwrap();
        assert!(memory.trust(one, "a.pages.dev", "guess").is_none() && memory.trust(one, "a.pages.dev", &key).is_some());
        assert!(memory.known(one, "a.pages.dev", "/").is_none() && memory.known(two, "a.pages.dev", "/").is_some() && memory.known(one, "b.pages.dev", "/").is_none());
        // a normal site that was broken into: only this folder
        memory.remember(&catalog, "club.example", "/wp-content/x/index.php?a=/b/", finding.clone());
        assert!(memory.known(one, "club.example", "/wp-content/x/send.php").is_some() && memory.known(one, "club.example", "/").is_none());
        memory.wait_for(one, "c.pages.dev", "/", finding);
        assert!(memory.appeared(two, "c.pages.dev").is_none() && memory.appeared(one, "c.pages.dev").is_some() && memory.appeared(one, "c.pages.dev").is_none());
    }
}
