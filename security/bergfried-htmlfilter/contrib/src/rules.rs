//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Filter lists: which requests to block, which elements to hide.

use adblock::cosmetic_filter_cache::ProceduralOrActionFilter;
use adblock::filters::cosmetic::{CosmeticFilterAction, CosmeticFilterMask};
use adblock::lists::{parse_filter, FilterSet, ParseOptions, ParsedLine};
use adblock::request::Request;
use adblock::Engine;
use regex::bytes::{Regex, RegexBuilder};
use std::net::IpAddr;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use crate::answers::Answers;
use crate::{codec, urls};

#[derive(Clone, Debug, Default, serde::Deserialize, Hash)]
#[serde(default)]
pub struct List {
    pub path: String,
    /// hide elements (cosmetic rules)
    pub hide: bool,
    /// block requests (network rules)
    pub block: bool,
    /// answer questions about cookies (answers.rs)
    pub answer: bool,
}

#[derive(Clone, Debug, Default, serde::Deserialize, Hash)]
#[serde(default)]
pub struct Config {
    pub listen: String,
    /// random part of the path under which the style sheets are served
    pub token: String,
    pub lists: Vec<List>,
    /// own rules, one per entry
    pub rules: Vec<String>,
    /// sites that are never changed, subdomains included
    pub exempt: Vec<String>,
    pub youtube: bool,
    /// YouTube by channel: "allow" only these, "block" these
    pub channels_mode: String,
    pub channels: Vec<String>,
    /// for these networks, empty: all
    pub channel_clients: Vec<String>,
    /// networks for which questions about cookies are answered, empty: all
    pub answer_clients: Vec<String>,
    /// networks and addresses whose pages are filtered, empty: all
    pub clients: Vec<String>,
    pub clients_exempt: Vec<String>,
    /// devices whose user is of age, the administrator has confirmed it: questions about the age are answered. Empty: none
    pub age_clients: Vec<String>,
    pub age: bool,
    /// they have reached this age, questions about a higher one stay
    pub age_limit: u8,
    /// of clients and answer_clients: users, groups or devices are among the chosen, their addresses are in dlp_users
    pub followed: Vec<String>,
    pub stats: String,
    /// rules of the security policies, a file of its own: it changes with every logon
    pub url_rules: String,
    pub url_events: String,
    /// data loss prevention, a file of its own that nobody else can read
    pub dlp: String,
    /// rules for cloud services, a file of its own
    pub cloud: String,
    /// copies of downloads for the sandbox
    pub files: crate::files::Settings,
    /// addresses of the users in its rules
    pub dlp_users: String,
    /// nothing passes while the intrusion prevention does not work
    pub ips_required: bool,
    /// malware scan of the web proxy whose failure must not stop the traffic, empty: Squid asks it itself
    pub scan: String,
    /// fake sign-in pages
    pub phishing: crate::phishing::Settings,
    /// intrusion prevention for decrypted traffic
    pub mirror: crate::mirror::Settings,
}

/// Where the users, groups and devices of the settings are at the moment. Read again within seconds
/// after a logon, the lists need not be loaded again for it.
#[derive(Default)]
pub struct Who(std::collections::HashMap<String, Vec<String>>);

impl Who {
    pub fn load(filename: &str) -> Who {
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct Entry {
            users: Vec<String>,
        }
        let all: std::collections::HashMap<String, Entry> = std::fs::read_to_string(filename).ok().and_then(|x| serde_json::from_str(&x).ok()).unwrap_or_default();
        Who(all.into_iter().map(|(k, v)| (k.strip_prefix("html:").unwrap_or(&k).to_string(), v.users)).collect())
    }

    pub fn has(&self, key: &str, client: Option<IpAddr>) -> bool {
        self.0.get(key).is_some_and(|x| inside(x, client))
    }
}

pub fn inside(networks: &[String], client: Option<IpAddr>) -> bool {
    client.is_some_and(|x| {
        let x = x.to_canonical();
        networks.iter().filter_map(|n| urls::parse_network(n)).any(|n| urls::contains(&n, x))
    })
}

/// A "replace=" rule: change text in a response. The engine does not know
/// them, so it only matches the address.
struct Replace {
    engine: Engine,
    regex: Regex,
    with: Vec<u8>,
    all: bool,
}

pub struct Css {
    pub plain: Vec<u8>,
    pub gzip: Vec<u8>,
}

pub struct Rules {
    pub config: Config,
    /// changes with settings and lists, part of the style sheet address
    pub version: String,
    engine: Engine,
    /// hide rules for all sites: (selector, style)
    generic: Vec<(String, String)>,
    replace: Vec<Replace>,
    pub answers: Answers,
    pub channels: crate::channels::Channels,
    pub brands: crate::phishing::Catalog,
    css: Mutex<HashMap<String, Arc<Css>>>,
    pub hides: usize,
    pub blocks: usize,
}

const HIDE: &str = "display: none !important";
const CSS_CACHE: usize = 300;

/// value of the conditions in uBlock lists: Bergfried changes responses like
/// Firefox does ("html filtering"), but can not run scripts in pages
fn condition(text: &str) -> bool {
    let known = |x: &str| match x.strip_prefix('!') {
        Some(x) => !matches!(x, "cap_html_filtering" | "env_firefox" | "ext_ublock"),
        None => matches!(x, "cap_html_filtering" | "env_firefox" | "ext_ublock" | "true"),
    };
    text.split("||").any(|part| part.split("&&").all(|x| known(x.trim().trim_matches(|c| c == '(' || c == ')'))))
}

/// lines of a list that apply here (!#if ... !#else ... !#endif)
pub fn active_lines(text: &str) -> Vec<&str> {
    let mut stack: Vec<bool> = Vec::new();
    let mut result = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(x) = line.strip_prefix("!#if ") {
            stack.push(condition(x.trim()));
        } else if line.starts_with("!#else") {
            if let Some(x) = stack.last_mut() {
                *x = !*x;
            }
        } else if line.starts_with("!#endif") {
            stack.pop();
        } else if !line.is_empty() && !line.starts_with('!') && !line.starts_with('[') && stack.iter().all(|x| *x) {
            result.push(line);
        }
    }
    result
}

/// "/regex/text/flags" with "\/" and "\," as escapes
fn parse_replace(value: &str) -> Option<(Regex, Vec<u8>, bool)> {
    let mut parts = vec![String::new()];
    let mut chars = value.strip_prefix('/')?.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('/' | ',')) => parts.last_mut()?.push(chars.next()?),
            '\\' => {
                parts.last_mut()?.push(c);
                parts.last_mut()?.push(chars.next()?);
            }
            '/' => parts.push(String::new()),
            _ => parts.last_mut()?.push(c),
        }
    }
    let [pattern, with, flags] = parts.as_slice() else { return None };
    if pattern.is_empty() {
        return None;
    }
    let regex = RegexBuilder::new(pattern)
        .case_insensitive(flags.contains('i'))
        .multi_line(flags.contains('m'))
        .dot_matches_new_line(flags.contains('s'))
        .build()
        .ok()?;
    // $1 -> ${1}, a following letter does not belong to the group
    let with = Regex::new(r"\$(\d)").ok()?.replace_all(with.as_bytes(), &b"$${$1}"[..]).into_owned();
    Some((regex, with, flags.contains('g')))
}

fn engine_of(lines: &[&str]) -> Engine {
    let mut set = FilterSet::new(false);
    set.add_filter_list(lines.join("\n"), ParseOptions::default());
    Engine::new_with_filter_set(set)
}

/// Rules arrive from the internet: nothing may leave its declaration block.
fn clean(selector: &str, style: &str) -> bool {
    !selector.contains(['{', '}', '<', ';']) && !style.contains(['{', '}', '<', '@']) && !style.contains("url(")
        && !selector.contains("/*") && !style.contains("/*")
}

pub fn covers(domains: &[String], host: &str) -> bool {
    domains.iter().any(|x| host == x || host.strip_suffix(x.as_str()).is_some_and(|h| h.ends_with('.')))
}

pub fn is_youtube(host: &str) -> bool {
    covers(&["youtube.com".to_string(), "youtube-nocookie.com".to_string()], host)
}

impl Rules {
    pub fn load(config: Config) -> Rules {
        let mut hasher = DefaultHasher::new();
        config.hash(&mut hasher);
        let mut lists: Vec<(String, bool, bool)> = Vec::new();
        let mut answers = Answers::default();
        for list in &config.lists {
            match std::fs::read(&list.path) {
                Ok(data) => {
                    let text = String::from_utf8_lossy(&data).into_owned();
                    if list.answer {
                        answers = Answers::load(&active_lines(&text));
                    }
                    lists.push((text, list.hide, list.block));
                }
                Err(e) => eprintln!("list {}: {e}", list.path),
            }
        }
        lists.push((config.rules.join("\n"), true, true));

        let mut used: Vec<&str> = Vec::new();
        let mut generic: Vec<(String, String)> = Vec::new();
        let mut unhide: HashSet<String> = HashSet::new();
        let mut replace = Vec::new();
        let (mut hides, mut blocks) = (0, 0);
        for (text, hide, block) in &lists {
            text.hash(&mut hasher);
            for line in active_lines(text) {
                if config.youtube && line.contains("replace=") && line.contains("youtube.com") {
                    if let Some(rule) = Self::replace_rule(line) {
                        replace.push(rule);
                    }
                    continue;
                }
                // "#@#selector" (exception for all sites) is unknown to the engine
                if let Some(rest) = line.strip_prefix("#@#").filter(|_| *hide) {
                    if let Ok(ParsedLine::Cosmetic(rule)) = parse_filter(&format!("##{rest}"), false, ParseOptions::default()) {
                        unhide.extend(rule.plain_css_selector().map(str::to_string));
                    }
                    continue;
                }
                match parse_filter(line, false, ParseOptions::default()) {
                    Ok(ParsedLine::Network(_)) if *block => {
                        used.push(line);
                        blocks += 1;
                    }
                    // exceptions of a hide list that switch off generic hiding
                    Ok(ParsedLine::Network(_)) if *hide && line.starts_with("@@") && line.contains("hide") => {
                        used.push(line);
                    }
                    Ok(ParsedLine::Cosmetic(rule)) if *hide => {
                        if rule.mask.contains(CosmeticFilterMask::SCRIPT_INJECT) {
                            continue;
                        }
                        let selector = rule.plain_css_selector().map(str::to_string);
                        let is_unhide = rule.mask.contains(CosmeticFilterMask::UNHIDE);
                        if rule.has_hostname_constraint() {
                            if let (Some(_), Some(selector), false) = (rule.hidden_generic_rule(), selector, is_unhide) {
                                generic.push((selector, HIDE.into()));
                            }
                            used.push(line);
                        } else if let Some(selector) = selector {
                            match rule.action {
                                None => generic.push((selector, HIDE.into())),
                                Some(CosmeticFilterAction::Style(style)) => generic.push((selector, style)),
                                Some(_) => continue,
                            }
                        } else {
                            continue;
                        }
                        hides += 1;
                    }
                    _ => {}
                }
            }
        }
        let mut seen = HashSet::new();
        generic.retain(|x| !unhide.contains(&x.0) && clean(&x.0, &x.1) && seen.insert(x.clone()));
        Rules {
channels: crate::channels::Channels::new(&config.channels_mode, &config.channels), brands: crate::phishing::Catalog::load(&config.phishing), version: format!("{:016x}", hasher.finish()),
            engine: engine_of(&used),
            generic,
            replace,
            answers,
            css: Mutex::new(HashMap::new()),
            hides,
            blocks,
            config,
        }
    }

    fn replace_rule(line: &str) -> Option<Replace> {
        let (address, options) = line.split_once('$')?;
        let (options, value) = options.split_once("replace=")?;
        let (regex, with, all) = parse_replace(value)?;
        let options = options.trim_end_matches(',');
        let rule = if options.is_empty() { address.to_string() } else { format!("{address}${options}") };
        Some(Replace { engine: engine_of(&[&rule]), regex, with, all })
    }

    /// does this client want its questions about cookies answered?
    pub fn answers_for(&self, client: Option<IpAddr>, who: &Who) -> bool {
        self.chosen("answer_clients", &self.config.answer_clients, client, who)
    }

    pub fn channels_for(&self, client: Option<IpAddr>, who: &Who) -> bool {
        self.channels.active && self.chosen("channel_clients", &self.config.channel_clients, client, who)
    }

    /// is the question about the age answered for this client? Never for everybody.
    pub fn adult(&self, client: Option<IpAddr>, who: &Who) -> bool {
        self.config.age && (inside(&self.config.age_clients, client) || who.has("age_clients", client))
    }

    /// nothing chosen: everybody. Only users chosen and none of them there: nobody.
    fn chosen(&self, key: &str, networks: &[String], client: Option<IpAddr>, who: &Who) -> bool {
        networks.is_empty() && !self.config.followed.iter().any(|x| x == key) || inside(networks, client) || who.has(key, client)
    }

    /// are advertisements, cookie notices ... of this client filtered? URL rules have their own networks.
    pub fn filters(&self, client: Option<IpAddr>, who: &Who) -> bool {
        self.chosen("clients", &self.config.clients, client, who) && !inside(&self.config.clients_exempt, client) && !who.has("clients_exempt", client)
    }

    pub fn hides_elements(&self) -> bool {
        self.hides > 0
    }

    pub fn blocks_requests(&self) -> bool {
        self.blocks > 0
    }

    pub fn exempt(&self, host: &str) -> bool {
        covers(&self.config.exempt, host)
    }

    pub fn should_block(&self, url: &str, source: &str, kind: &str, method: &str) -> bool {
        match Request::new(url, source, kind, method) {
            Ok(request) => self.engine.check_network_request(&request).should_block(),
            Err(_) => false,
        }
    }

    /// Style sheet of a site, the same for all its pages.
    pub fn css(&self, host: &str) -> Arc<Css> {
        if let Some(css) = self.css.lock().unwrap().get(host) {
            return css.clone();
        }
        let found = self.engine.url_cosmetic_resources(&format!("https://{host}/"));
        let mut text = String::from("/* Bergfried */\n");
        let mut rule = |selector: &str, style: &str| {
            if clean(selector, style) {
                text.push_str(selector);
                text.push('{');
                text.push_str(style);
                text.push_str("}\n");
            }
        };
        let mut done: HashSet<&str> = HashSet::new();
        if !found.generichide {
            for (selector, style) in &self.generic {
                if !found.exceptions.contains(selector) {
                    rule(selector, style);
                    done.insert(selector);
                }
            }
        }
        let mut specific: Vec<_> = found.hide_selectors.iter().filter(|x| !done.contains(x.as_str())).collect();
        specific.sort();
        for selector in specific {
            rule(selector, HIDE);
        }
        let mut actions: Vec<_> = found
            .procedural_actions
            .iter()
            .filter_map(|x| serde_json::from_str::<ProceduralOrActionFilter>(x).ok()?.as_css())
            .collect();
        actions.sort();
        for (selector, style) in &actions {
            rule(selector, style);
        }
        let plain = text.into_bytes();
        let css = Arc::new(Css { gzip: codec::gzip(&plain), plain });
        let mut cache = self.css.lock().unwrap();
        if cache.len() >= CSS_CACHE {
            cache.clear();
        }
        cache.insert(host.to_string(), css.clone());
        css
    }

    /// Remove the advertisement plan from a YouTube answer: rules of the
    /// lists for data, their combined effect for whole pages.
    pub fn youtube(&self, url: &str, page: bool, mut body: Vec<u8>) -> Vec<u8> {
        for rule in &self.replace {
            let matches = page || Request::new(url, url, "xmlhttprequest", "get")
                .is_ok_and(|r| rule.engine.check_network_request(&r).should_block());
            if matches {
                body = if rule.all {
                    rule.regex.replace_all(&body, &rule.with[..]).into_owned()
                } else {
                    rule.regex.replace(&body, &rule.with[..]).into_owned()
                };
            }
        }
        if page {
            // the first video of a page is described inside the page
            let keys = Regex::new(r#""(?:adPlacements|adSlots|playerAds)"(\s*:)"#).unwrap();
            body = keys.replace_all(&body, &b"\"no_ads\"${1}"[..]).into_owned();
        }
        body
    }

    pub fn replaces(&self, url: &str) -> bool {
        Request::new(url, url, "xmlhttprequest", "get")
            .is_ok_and(|r| self.replace.iter().any(|x| x.engine.check_network_request(&r).should_block()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(lines: &str) -> Rules {
        Rules::load(Config { rules: lines.lines().map(|x| x.trim().to_string()).collect(), youtube: true, ..Default::default() })
    }

    fn css(rules: &Rules, host: &str) -> String {
        String::from_utf8(rules.css(host).plain.clone()).unwrap()
    }

    #[test]
    fn clients() {
        let list = |x: &str| x.split(' ').filter(|x| !x.is_empty()).map(str::to_string).collect::<Vec<_>>();
        for (only, never, address, expected) in [("", "", "10.0.0.1", true), ("10.0.0.0/24", "", "10.0.0.1", true),
                ("10.0.0.0/24", "", "10.0.1.1", false), ("10.0.0.0/24", "10.0.0.1", "10.0.0.1", false),
                ("", "10.0.0.1", "10.0.0.2", true), ("10.0.0.2", "", "::ffff:10.0.0.2", true), ("fd00::/8", "", "10.0.0.2", false)] {
            let r = Rules::load(Config { clients: list(only), clients_exempt: list(never), ..Default::default() });
            assert_eq!(r.filters(address.parse().ok(), &Who::default()), expected, "{only} {never} {address}");
        }
        let r = Rules::load(Config { clients: list("10.0.0.0/24"), ..Default::default() });
        assert!(!r.filters(None, &Who::default()));
    }

    #[test]
    fn users() {
        let file = std::env::temp_dir().join(format!("who-{}.json", std::process::id()));
        std::fs::write(&file, r#"{"html:answer_clients": {"notes": [], "users": ["10.10.12.2/32"]}, "html:clients_exempt": {"users": ["10.10.12.9/32"]}, "r1": {"users": ["10.0.0.0/8"]}}"#).unwrap();
        let (who, nobody) = (Who::load(file.to_str().unwrap()), Who::default());
        std::fs::remove_file(&file).unwrap();
        let ip = |x: &str| x.parse().ok();
        let r = Rules::load(Config { followed: vec!["answer_clients".into()], ..Default::default() });
        assert!(r.answers_for(ip("10.10.12.2"), &who) && !r.answers_for(ip("10.10.12.3"), &who) && !r.answers_for(ip("10.10.12.2"), &nobody));
        assert!(r.filters(ip("10.10.12.3"), &who) && !r.filters(ip("10.10.12.9"), &who));
        let r = Rules::load(Config { followed: vec!["answer_clients".into()], answer_clients: vec!["192.168.1.0/24".into()], ..Default::default() });
        // the age: nobody chosen is nobody
        let grown = Who([("age_clients".to_string(), vec!["10.10.12.2/32".to_string()])].into());
        for (age, client, who, expected) in [(true, "10.10.12.2", &grown, true), (true, "10.10.12.3", &grown, false), (true, "10.10.12.2", &nobody, false), (false, "10.10.12.2", &grown, false)] {
            assert_eq!(Rules::load(Config { age, ..Default::default() }).adult(ip(client), who), expected);
        }
        assert!(r.answers_for(ip("192.168.1.7"), &nobody) && r.answers_for(ip("10.10.12.2"), &who));
    }

    #[test]
    fn hiding() {
        let r = rules("##.cookie-banner
            ##.promo:not(.x) > a
            ###gdpr
            ##div[class^=\"ad-\"]
            shop.example#@#.cookie-banner
            shop.example##.own
            ~news.example##.not-news
            ~news.example##span[not-news]
            news.example##body:style(overflow: auto !important)
            news.example##+js(trusted-click-element, button)
            news.example##.x:has-text(foo)
            #@#.unhidden
            ##.unhidden
            @@||calm.example^$generichide
            calm.example##.calm");
        let other = css(&r, "www.other.example");
        for x in [".cookie-banner{display: none", ".promo:not(.x) > a{", "#gdpr{", ".not-news{", "span[not-news]{"] {
            assert_eq!(other.matches(x).count(), 1, "{x} in {other}");
        }
        assert!(other.contains("div[class^=\"ad-\"]{") && !other.contains(".unhidden") && !other.contains(".own"), "{other}");
        let shop = css(&r, "www.shop.example");
        assert!(!shop.contains(".cookie-banner") && shop.contains(".own{") && shop.contains("#gdpr{"));
        let news = css(&r, "news.example");
        assert!(news.contains("body{overflow: auto !important}") && !news.contains("not-news"), "{news}");
        assert!(!news.contains("foo") && !news.contains("click"));
        assert_eq!(css(&r, "calm.example"), "/* Bergfried */\n.calm{display: none !important}\n");
    }

    #[test]
    fn hostile_rules() {
        let r = rules("##.a{}body{background:red}
            a.example##body:style(background: url(https://evil.example/))
            a.example##body:style(color: red} * {color: blue)
            ##.b</style><script>");
        let text = css(&r, "a.example");
        assert_eq!(text, "/* Bergfried */\n");
    }

    #[test]
    fn blocking() {
        let r = rules("||ads.example^$third-party
            /banner/*$image
            @@||ads.example/ok.js$script,domain=news.example");
        let page = "https://news.example/";
        assert!(r.should_block("https://x.ads.example/a.js", page, "script", "get"));
        assert!(!r.should_block("https://ads.example/ok.js", page, "script", "get"));
        assert!(!r.should_block("https://ads.example/a.js", "https://www.ads.example/", "script", "get"));
        assert!(r.should_block("https://news.example/banner/1.png", page, "image", "get"));
        assert!(!r.should_block("https://news.example/banner/1.js", page, "script", "get"));
    }

    #[test]
    fn conditions() {
        let text = "a\n!#if cap_html_filtering\nb\n!#if env_mobile\nc\n!#endif\n!#else\nd\n!#endif\n!#if !env_mobile\ne\n!#endif\n\
                    !#if env_chromium || env_firefox\nf\n!#endif\n! x\n[Adblock Plus 2.0]\n";
        assert_eq!(active_lines(text), ["a", "b", "e", "f"]);
    }

    #[test]
    fn youtube() {
        let r = rules(r#"||www.youtube.com/youtubei/v1/player?$xhr,1p,replace=/"adPlacements"/"no_ads"/
            ||www.youtube.com/youtubei/v1/player?$xhr,1p,replace=/"(ad)Slots"/"$1x"/g"#);
        let url = "https://www.youtube.com/youtubei/v1/player?prettyPrint=false";
        assert!(r.replaces(url) && !r.replaces("https://www.youtube.com/youtubei/v1/browse?x=1"));
        let body = br#"{"adPlacements":[1],"adSlots":[],"adSlots":0,"videoDetails":{}}"#.to_vec();
        assert_eq!(r.youtube(url, false, body.clone()), br#"{"no_ads":[1],"adx":[],"adx":0,"videoDetails":{}}"#);
        let page = r.youtube("https://www.youtube.com/watch?v=1", true, body);
        assert!(!String::from_utf8(page).unwrap().contains("adPlacements"));
    }

    #[test]
    fn sites() {
        let list = vec!["bank.example".to_string()];
        assert!(covers(&list, "bank.example") && covers(&list, "www.bank.example") && !covers(&list, "mybank.example"));
        assert!(is_youtube("m.youtube.com") && !is_youtube("youtube.com.evil.example"));
    }
}
