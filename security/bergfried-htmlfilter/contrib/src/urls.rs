//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! URL rules of the security policies: which client may open which address.

use crate::files::State;
use crate::links::Links;
use regex::RegexSet;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(serde::Deserialize)]
struct RawPolicy {
    #[serde(default)]
    name: String,
    networks: Vec<String>,
    #[serde(default)]
    log: bool,
    /// action, host, path
    rules: Vec<(String, String, String)>,
}

#[derive(serde::Deserialize)]
struct Raw {
    policies: Vec<RawPolicy>,
    /// lists of single malicious addresses, links.rs
    #[serde(default)]
    links: Vec<RawLinks>,
    /// what the policies block by name: the handshake may have named another server than the request
    #[serde(default)]
    names: Vec<RawNames>,
    #[serde(default)]
    allowed: Vec<RawNames>,
}

#[derive(serde::Deserialize)]
struct RawNames {
    #[serde(default)]
    name: String,
    networks: Vec<String>,
    #[serde(default)]
    log: bool,
    /// "*.example.com" includes example.com
    names: Vec<String>,
}

struct Names {
    name: String,
    networks: Vec<(IpAddr, u8)>,
    log: bool,
    names: HashSet<String>,
}

impl Names {
    fn new(raw: RawNames) -> Names {
        Names {
            networks: raw.networks.iter().filter_map(|x| parse_network(x)).collect(),
            names: raw.names.iter().map(|x| x.to_lowercase()).collect(),
            name: raw.name,
            log: raw.log,
        }
    }

    /// :return: the entry for this host
    fn find(&self, client: IpAddr, host: &str) -> Option<&str> {
        if !self.networks.iter().any(|n| contains(n, client)) {
            return None;
        }
        if let Some(x) = self.names.get(host) {
            return Some(x);
        }
        let mut rest = Some(host);
        while let Some(name) = rest {
            if let Some(x) = self.names.get(&format!("*.{name}")) {
                return Some(x);
            }
            rest = name.split_once('.').map(|x| x.1);
        }
        None
    }
}

/// name without port, dot at the end and capitals
fn bare(host: &str) -> String {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.bytes().all(|x| x.is_ascii_digit()) => name,
        _ => host,
    };
    name.trim_end_matches('.').to_lowercase()
}

#[derive(serde::Deserialize)]
struct RawLinks {
    name: String,
    list: String,
    networks: Vec<String>,
    #[serde(default)]
    log: bool,
    files: Vec<String>,
}

struct LinkPolicy {
    name: String,
    list: String,
    networks: Vec<(IpAddr, u8)>,
    log: bool,
    links: Links,
}

struct Policy {
    name: String,
    networks: Vec<(IpAddr, u8)>,
    log: bool,
    set: RegexSet,
    /// (allowed?, text for the event log)
    rules: Vec<(bool, String)>,
}

#[derive(Default)]
pub struct UrlRules {
    policies: Vec<Policy>,
    links: Vec<LinkPolicy>,
    names: Vec<Names>,
    allowed: Vec<Names>,
}

pub struct Verdict<'a> {
    pub policy: &'a str,
    pub rule: &'a str,
    pub log: bool,
    /// a known malicious address, not a wish of the administrator
    pub malicious: bool,
}

fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(x) => (u128::from(u32::from(x)), 32),
        IpAddr::V6(x) => (u128::from(x), 128),
    }
}

pub fn contains(network: &(IpAddr, u8), address: IpAddr) -> bool {
    let ((net, size), (address, other)) = (bits(network.0), bits(address));
    let shift = u32::from(size - network.1);
    size == other && (net ^ address).checked_shr(shift).unwrap_or(0) == 0
}

pub fn parse_network(text: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = text.split_once('/').map_or((text, None), |(a, p)| (a, Some(p)));
    let address: IpAddr = address.parse().ok()?;
    let size = bits(address).1;
    let prefix = prefix.map_or(Some(size), |x| x.parse().ok())?;
    (prefix <= size).then_some((address, prefix))
}

fn glob(text: &str) -> String {
    text.split('*').map(regex::escape).collect::<Vec<_>>().join(".*")
}

/// expression for "host/path?query", in lower case
fn pattern(host: &str, path: &str) -> String {
    let host = host.to_lowercase();
    // a name stands for its subdomains too
    let host = match host.strip_prefix("*.") {
        Some(x) => format!("(?:[^/]*\\.)?{}", glob(x).replace(".*", "[^/]*")),
        None => format!("(?:[^/]*\\.)?{}", glob(&host).replace(".*", "[^/]*")),
    };
    let path = normalize(path);
    let end = if path.is_empty() || path == "/" {
        "/".to_string()
    } else if path.ends_with(['*', '/', '=', '&', '?']) {
        glob(&path)
    } else {
        // "/games" also means /games/x and /games?x, not /gamestop
        format!("{}(?:[/?#&]|$)", glob(&path))
    };
    format!("^{host}{end}")
}

/// one spelling for the same address: %61 is a, // is /, /x/../y is /y, lower case
pub fn normalize(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut query = false;
    let mut i = 0;
    while i < bytes.len() {
        let mut c = bytes[i];
        if c == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
            if let Some(x) = hex.filter(|x| x.is_ascii_alphanumeric() || b"-._~".contains(x)) {
                c = x;
                i += 2;
            }
        }
        i += 1;
        query |= c == b'?';
        if c == b'/' && !query && result.last() == Some(&b'/') {
            continue;
        }
        result.push(c);
        // a browser resolves these itself, other programs send them as they are and the server resolves them
        if !query && (c == b'/' || i >= bytes.len() || matches!(bytes[i], b'?' | b'#')) {
            let end = result.len() - usize::from(c == b'/');
            let start = result[..end].iter().rposition(|x| *x == b'/').map_or(0, |x| x + 1);
            match &result[start..end] {
                b"." if start > 0 => result.truncate(start),
                b".." if start > 0 => {
                    let parent = result[..start - 1].iter().rposition(|x| *x == b'/').map_or(start, |x| x + 1);
                    result.truncate(parent);
                }
                _ => {}
            }
        }
    }
    String::from_utf8_lossy(&result).to_lowercase()
}

impl UrlRules {
    pub fn load(filename: &str) -> UrlRules {
        let Ok(text) = std::fs::read_to_string(filename) else { return UrlRules::default() };
        UrlRules::parse(&text).unwrap_or_else(|e| {
            eprintln!("{filename}: {e}");
            UrlRules::default()
        })
    }

    fn parse(text: &str) -> Result<UrlRules, String> {
        let raw: Raw = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut policies = Vec::new();
        for item in raw.policies {
            policies.push(Policy {
                networks: item.networks.iter().filter_map(|x| parse_network(x)).collect(),
                set: RegexSet::new(item.rules.iter().map(|(_, host, path)| pattern(host, path))).map_err(|e| e.to_string())?,
                rules: item.rules.into_iter().map(|(action, host, path)| (action == "allow", format!("{host}{path}"))).collect(),
                name: item.name,
                log: item.log,
            });
        }
        let links = raw.links.into_iter().map(|x| LinkPolicy {
            networks: x.networks.iter().filter_map(|x| parse_network(x)).collect(),
            links: Links::load(&x.files),
            name: x.name,
            list: x.list,
            log: x.log,
        }).collect();
        let names = raw.names.into_iter().map(Names::new).collect();
        let allowed = raw.allowed.into_iter().map(Names::new).collect();
        Ok(UrlRules { policies, links, names, allowed })
    }

    pub fn count(&self) -> usize {
        self.policies.iter().map(|x| x.rules.len()).sum()
    }

    pub fn count_links(&self) -> usize {
        self.links.iter().map(|x| x.links.len()).sum()
    }

    /// the rule that blocks this address for this client; an "allow" also counts for the lists of malicious addresses. The first match in all policies of the client wins
    pub fn blocked(&self, client: IpAddr, host: &str, path: &str) -> Option<Verdict<'_>> {
        let client = client.to_canonical();
        if !self.names.is_empty() {
            let host = bare(host);
            if let Some((policy, rule)) = self.names.iter().find_map(|x| x.find(client, &host).map(|y| (x, y))) {
                if !self.allowed.iter().any(|x| x.find(client, &host).is_some()) {
                    return Some(Verdict { policy: &policy.name, rule, log: policy.log, malicious: false });
                }
            }
        }
        let mut address = None;
        for policy in self.policies.iter().filter(|x| x.networks.iter().any(|n| contains(n, client))) {
            let address = address.get_or_insert_with(|| {
                let path = path.split('#').next().unwrap_or("");
                let path = if path.starts_with('/') { normalize(path) } else { normalize(&format!("/{path}")) };
                format!("{}{path}", host.trim_end_matches('.'))
            });
            if let Some(first) = policy.set.matches(address).iter().next() {
                let (allowed, rule) = &policy.rules[first];
                return (!allowed).then_some(Verdict { policy: &policy.name, rule, log: policy.log, malicious: false });
            }
        }
        self.links.iter().find(|x| x.networks.iter().any(|n| contains(n, client)) && x.links.contains(host, path))
            .map(|x| Verdict { policy: &x.name, rule: &x.list, log: x.log, malicious: true })
    }
}

/// Events for the log of Bergfried: client, policy, rule and host name, never the full address.
#[derive(Default)]
pub struct Journal {
    recent: Mutex<HashMap<(IpAddr, String), Instant>>,
}

const MAX_JOURNAL: u64 = 5 * 1024 * 1024;

impl Journal {
    pub fn write(&self, filename: &str, time: u64, client: IpAddr, host: &str, verdict: &Verdict) {
        if filename.is_empty() || !verdict.log {
            return;
        }
        let mut recent = self.recent.lock().unwrap();
        // a page asks for many files, one line in ten seconds is enough
        let key = (client, format!("{host} {}", verdict.rule));
        if recent.get(&key).is_some_and(|x| x.elapsed() < Duration::from_secs(10)) {
            return;
        }
        if recent.len() > 10_000 {
            recent.clear();
        }
        recent.insert(key, Instant::now());
        append(filename, &serde_json::json!({"time": time, "src": client.to_canonical().to_string(), "host": host,
            "policy": verdict.policy, "rule": verdict.rule}));
    }
}

pub fn append(filename: &str, line: &serde_json::Value) {
    if std::fs::metadata(filename).is_ok_and(|x| x.len() > MAX_JOURNAL) {
        let _ = std::fs::rename(filename, format!("{filename}.0"));
    }
    let file = std::fs::OpenOptions::new().create(true).append(true).open(filename);
    if let Err(e) = file.and_then(|mut x| x.write_all(format!("{line}\n").as_bytes())) {
        eprintln!("{filename}: {e}");
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// what a person sees instead of the page
pub fn page(host: &str, policy: &str, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    render(host, policy, if german {
        ("de", "Seite gesperrt", "Diese Adresse ist in diesem Netz gesperrt.", "Richtlinie")
    } else {
        ("en", "Page blocked", "This address is blocked on this network.", "Policy")
    })
}

/// single addresses of a list, the rest of the site is fine
pub fn malicious_page(host: &str, list: &str, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    render(host, list, if german {
        ("de", "Gefährliche Adresse gesperrt", "Unter dieser Adresse wurde Schadsoftware oder eine gefälschte Seite gemeldet. Andere Seiten dieses Anbieters gehen weiter.", "Quelle")
    } else {
        ("en", "Dangerous address blocked", "Malware or a fake page was reported at this address. Other pages of this service still work.", "Source")
    })
}

/// the intrusion prevention cut the connection to this server
/// the intrusion prevention does not work and nothing may pass without it
pub fn failed_page(host: &str, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    render(host, "Bergfried", if german {
        ("de", "Schutz ausgefallen", "Die Angriffserkennung der Firewall arbeitet gerade nicht. Bis sie wieder läuft, bleibt \
          diese Verbindung gesperrt. Nach einem Neustart dauert das etwa eine Minute.", "Quelle")
    } else {
        ("en", "Protection not available", "The attack detection of the firewall is not working. The connection stays blocked until it \
          is back. After a restart this takes about a minute.", "Source")
    })
}

pub fn attack_page(host: &str, rule: &str, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    render(host, rule, if german {
        ("de", "Verbindung gesperrt", "Die Firewall hat in dieser Verbindung einen Angriff oder Schadsoftware erkannt.", "Regel")
    } else {
        ("en", "Connection blocked", "The firewall found an attack or malware in this connection.", "Rule")
    })
}

/// a page that looks like that of a brand, at another address
pub fn phishing_page(host: &str, brand: &str, onward: Option<&str>, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    let page = render(host, brand, if german {
        ("de", "Vermutlich eine gefälschte Seite", "Diese Seite sieht aus wie die einer bekannten Marke und fragt nach Kennwort, Karte oder anderen Geheimnissen, sie liegt aber nicht bei dieser Marke.           Geben Sie dort nichts ein. Kam der Link in einer Nachricht, öffnen Sie die echte Seite lieber selbst über ihre bekannte Adresse.", "Nachgeahmt wird vermutlich")
    } else {
        ("en", "Probably a fake page", "This page looks like the one of a well-known brand and asks for a password, a card or other secrets, but it does not belong to this brand.           Do not enter anything there. If the link came in a message, better open the genuine page yourself with the address you know.", "Probably imitates")
    });
    match onward {
        None => page,
        Some(address) => page.replace("</body>", &format!("<p style=\"margin-top:3em\"><a style=\"color:#64748b\" href=\"{}\">{}</a></p></body>", escape(address),
            if german { "Ich kenne diese Seite, trotzdem öffnen" } else { "I know this page, open it anyway" })),
    }
}

/// a video of a channel that is not wanted here
pub fn channel_page(host: &str, channel: &str, language: &str) -> String {
    render(host, channel, if crate::channels::german(language) {
        ("de", "Kanal gesperrt", "Dieser YouTube-Kanal ist in diesem Netz nicht erlaubt.", "Kanal")
    } else {
        ("en", "Channel blocked", "This YouTube channel is not allowed in this network.", "Channel")
    })
}

/// a cloud service that is not wanted here, or an upload to it
pub fn cloud_page(host: &str, rule: &str, upload: bool, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    render(host, rule, match (german, upload) {
        (true, true) => ("de", "Hochladen gesperrt", "Zu diesem Cloud-Dienst dürfen aus diesem Netz keine Dateien hochgeladen werden. Es wurde nichts übertragen.", "Regel"),
        (true, false) => ("de", "Cloud-Dienst gesperrt", "Dieser Cloud-Dienst ist in diesem Netz nicht erlaubt.", "Regel"),
        (false, true) => ("en", "Upload blocked", "Files must not be uploaded to this cloud service from this network. Nothing was transferred.", "Rule"),
        (false, false) => ("en", "Cloud service blocked", "This cloud service is not allowed in this network.", "Rule"),
    })
}

/// a download that the sandbox examines; the page asks for the result and then fetches the file
pub fn waiting_page(host: &str, name: &str, address: &str, state: State, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    let text = |state: State| match (german, state) {
        (true, State::Waiting) => ("Die Datei wird geprüft", "Die Firewall hat diese Datei noch nie gesehen und probiert sie in einer abgeschotteten Umgebung aus. Das dauert meist einige Minuten. Der Download startet danach von selbst, lassen Sie diese Seite so lange offen."),
        (true, State::Passes) => ("Der Download startet", "Die Prüfung ist abgeschlossen. Diese Seite können Sie schließen, sobald der Download läuft."),
        (true, State::Malicious) => ("Schadsoftware erkannt", "Diese Datei hat sich in der Prüfung wie Schadsoftware verhalten. Sie wurde nicht heruntergeladen."),
        (true, State::Late) => ("Datei nicht geprüft", "Für diese Datei gibt es kein Ergebnis, und ungeprüfte Dateien sind in diesem Netz gesperrt. Wenden Sie sich an die Administration."),
        (false, State::Waiting) => ("The file is being examined", "The firewall has never seen this file and tries it in an isolated environment. This usually takes a few minutes. The download then starts by itself, please keep this page open."),
        (false, State::Passes) => ("The download starts", "The examination is finished. You can close this page as soon as the download is running."),
        (false, State::Malicious) => ("Malware found", "This file behaved like malware when it was examined. It was not downloaded."),
        (false, State::Late) => ("File not examined", "There is no result for this file, and files that were not examined are blocked in this network. Please contact the administrator."),
    };
    let (title, message) = text(state);
    let mut page = render(host, name, (if german { "de" } else { "en" }, title, message, if german { "Datei" } else { "File" }));
    if state == State::Waiting && !address.contains(['"', '<', '&']) {
        let texts = serde_json::json!({"clean": text(State::Passes), "malicious": text(State::Malicious), "late": text(State::Late), "gone": text(State::Late)});
        let script = format!("<script>(function(){{var a=\"{address}\",t={texts};function ask(){{fetch(a+\"?state\",{{cache:\"no-store\"}}).then(function(r){{return r.json()}}).then(function(x){{\
            if(!t[x.state]){{setTimeout(ask,5000);return}}document.title=t[x.state][0];document.querySelector(\"h1\").textContent=t[x.state][0];document.querySelector(\"p\").textContent=t[x.state][1];\
            if(x.state===\"clean\")location.href=a}}).catch(function(){{setTimeout(ask,15000)}})}}setTimeout(ask,3000)}})()</script></body>");
        page = page.replace("</body>", &script);
    }
    page
}

/// an upload with data that has to stay in the network
pub fn data_page(host: &str, rule: &str, language: &str) -> String {
    let german = language.trim_start().to_ascii_lowercase().starts_with("de");
    render(host, rule, if german {
        ("de", "Übertragung gestoppt", "Diese Daten dürfen das Netz nicht verlassen. Es wurde nichts übertragen.", "Regel")
    } else {
        ("en", "Transfer stopped", "This data must not leave the network. Nothing was transferred.", "Rule")
    })
}

fn render(host: &str, reason: &str, (lang, title, text, note): (&str, &str, &str, &str)) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" \
         content=\"width=device-width\"><title>{title}</title><style>body{{font:16px/1.5 system-ui,sans-serif;\
         max-width:32em;margin:15vh auto;padding:0 1em;color:#334155}}h1{{font-size:1.6em}}small{{color:#64748b}}</style>\
         </head><body><h1>{title}</h1><p>{text}</p><p><b>{}</b></p><small>{note}: {}</small></body></html>\n",
        escape(host), escape(reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> UrlRules {
        UrlRules::parse(r#"{"policies": [
            {"name": "Dev", "networks": ["192.168.1.7"], "log": true, "rules": [["allow", "example.com", "/games"]]},
            {"name": "All", "networks": ["192.168.1.0/24", "2001:db8::/64"], "log": true, "rules": [
                ["allow", "example.com", "/games/chess"], ["block", "example.com", "/games"],
                ["block", "*.example.net", "/*.exe"], ["block", "shop.example.org", ""],
                ["block", "*", "/*token="]]}]}"#).unwrap()
    }

    fn check(client: &str, host: &str, path: &str) -> bool {
        rules().blocked(client.parse().unwrap(), host, path).is_some()
    }

    #[test]
    fn addresses() {
        let c = "192.168.1.8";
        for (host, path, expected) in [
            ("example.com", "/games", true), ("example.com", "/games/x", true), ("example.com", "/games?x", true),
            ("www.example.com", "/Games/x", true), ("example.com", "/gamestop", false), ("example.com", "/", false),
            ("example.com", "/games/chess/1", false), ("example.com", "/g%61mes/", true), ("example.com", "//games", true),
            ("badexample.com", "/games", false), ("example.com.evil.org", "/games", false),
            ("evil.org", "/example.com/games", false),
            ("example.net", "/a/setup.exe", true), ("cdn.example.net", "/setup.exe?x=1", true), ("example.net", "/setup.exec", false),
            ("shop.example.org", "", true), ("shop.example.org", "?x", true), ("a.shop.example.org", "/x", true),
            ("example.org", "/", false), ("any.org", "/p?token=1", true),
        ] {
            assert_eq!(check(c, host, path), expected, "{host}{path}");
        }
    }

    #[test]
    fn names() {
        let rules = UrlRules::parse(r#"{"policies": [],
            "names": [{"name": "Social media", "networks": ["192.168.1.0/24"], "log": true, "names": ["*.video.example", "exact.example"]}],
            "allowed": [{"networks": ["0.0.0.0/0"], "names": ["ok.video.example"]}, {"networks": ["192.168.1.7"], "names": ["*.live.video.example"]}]}"#).unwrap();
        let check = |client: &str, host: &str| rules.blocked(client.parse().unwrap(), host, "/x").map(|x| x.rule.to_string());
        for (host, expected) in [("video.example", true), ("WWW.Video.example.", true), ("a.b.video.example:443", true), ("exact.example", true),
                                 ("www.exact.example", false), ("myvideo.example", false), ("ok.video.example", false), ("x.ok.video.example", true),
                                 ("a.live.video.example", true), ("example", false), ("", false), ("[2001:db8::1]:443", false)] {
            assert_eq!(check("192.168.1.8", host).is_some(), expected, "{host}");
        }
        assert_eq!(check("192.168.1.8", "www.video.example"), Some("*.video.example".into()));
        assert_eq!(check("192.168.1.7", "a.live.video.example"), None);
        assert_eq!(check("192.168.2.8", "video.example"), None);
    }

    #[test]
    fn malicious() {
        let file = std::env::temp_dir().join(format!("bergfried-links-{}", std::process::id()));
        std::fs::write(&file, "github.com/evil/tool\ngithub.com/good/tool\n").unwrap();
        let rules = UrlRules::parse(&serde_json::json!({
            "policies": [{"name": "Dev", "networks": ["192.168.1.0/24"], "rules": [["allow", "github.com", "/good/tool"]]}],
            "links": [{"name": "Threat protection", "list": "URLhaus", "networks": ["192.168.0.0/16"], "log": true, "files": [file]}]}).to_string()).unwrap();
        std::fs::remove_file(file).unwrap();
        let check = |client: &str, path: &str| rules.blocked(client.parse().unwrap(), "github.com", path).map(|x| (x.rule.to_string(), x.malicious));
        assert_eq!(check("192.168.1.5", "/evil/tool/x"), Some(("URLhaus".into(), true)));
        assert_eq!(check("192.168.1.5", "/good/tool"), None);                                // the administrator allows it
        assert_eq!(check("192.168.2.5", "/good/tool"), Some(("URLhaus".into(), true)));
        assert_eq!(check("10.0.0.1", "/evil/tool"), None);
        assert_eq!((rules.count(), rules.count_links()), (1, 2));
    }

    #[test]
    fn clients() {
        assert!(!check("192.168.1.7", "example.com", "/games"));         // the policy of the user comes first
        assert!(check("192.168.1.7", "shop.example.org", "/"));          // nothing there: the next policy
        assert!(!check("192.168.2.8", "example.com", "/games"));
        assert!(check("2001:db8::5", "example.com", "/games") && !check("2001:db8:1::5", "example.com", "/games"));
        assert!(check("::ffff:192.168.1.8", "example.com", "/games"));
    }

    #[test]
    fn texts() {
        let text = page("a<b>.example", "R&D", "de-DE,de;q=0.9");
        assert!(text.contains("Seite gesperrt") && text.contains("a&lt;b&gt;.example") && text.contains("R&amp;D"));
        assert!(page("a", "b", "en").contains("Page blocked"));
    }
}
