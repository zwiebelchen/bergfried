//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Answers to questions about cookies: rules of the uBlock list for cookie
//! notices that click a button or store an answer. Only their data is used,
//! the script (answers.js) is our own and always the same.

use std::collections::BTreeMap;

const SCRIPT: &str = include_str!("answers.js");
/// a rule for more servers than this is a mistake
const MAX_RULES: usize = 40;

struct Rule {
    sites: Vec<String>,
    not: Vec<String>,
    name: String,
    args: Vec<String>,
}

#[derive(Default)]
pub struct Answers {
    rules: Vec<Rule>,
    /// last two labels of a site, or "*" -> rules
    index: BTreeMap<String, Vec<usize>>,
    exceptions: Vec<Rule>,
}

/// arguments of "+js(name, a, 'b, c', d\, e)"
fn arguments(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut rest = text.trim();
    loop {
        if let Some(quote) = rest.chars().next().filter(|c| matches!(c, '\'' | '"' | '`')) {
            // quoted when the closing quote ends the argument
            let close = rest[1..].char_indices().map(|x| x.0 + 1)
                .find(|i| rest[*i..].starts_with(quote) && matches!(rest[i + 1..].trim_start().chars().next(), None | Some(',')));
            if let Some(i) = close {
                result.push(rest[1..i].to_string());
                match rest[i + 1..].trim_start().strip_prefix(',') {
                    Some(x) => rest = x.trim_start(),
                    None => return result,
                }
                continue;
            }
        }
        let mut word = String::new();
        let mut chars = rest.char_indices().peekable();
        let mut end = None;
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' if chars.peek().is_some_and(|x| x.1 == ',') => {
                    word.push(',');
                    chars.next();
                }
                ',' => {
                    end = Some(i);
                    break;
                }
                _ => word.push(c),
            }
        }
        result.push(word.trim().to_string());
        match end {
            Some(i) => rest = rest[i + 1..].trim_start(),
            None => return result,
        }
    }
}

fn matches(site: &str, host: &str) -> bool {
    if let Some(name) = site.strip_suffix(".*") {
        // any public suffix: at most two short labels after the name
        let rest = match host.strip_prefix(name) {
            Some(x) if x.starts_with('.') => &x[1..],
            _ => match host.find(&format!(".{name}.")) {
                Some(i) => &host[i + name.len() + 2..],
                None => return false,
            },
        };
        return !rest.is_empty() && rest.split('.').count() <= 2 && rest.len() <= 12;
    }
    host == site || host.strip_suffix(site).is_some_and(|x| x.ends_with('.'))
}

fn key(host: &str) -> String {
    let labels: Vec<&str> = host.rsplitn(3, '.').collect();
    if labels.len() < 2 { host.to_string() } else { format!("{}.{}", labels[1], labels[0]) }
}

impl Rule {
    fn parse(line: &str) -> Option<(Rule, bool)> {
        let (sites, text, exception) = match line.split_once("##+js(") {
            Some((a, b)) => (a, b, false),
            None => line.split_once("#@#+js(").map(|(a, b)| (a, b, true))?,
        };
        let mut args = arguments(text.strip_suffix(')')?);
        let name = args.remove(0).trim_end_matches(".js").to_string();
        if !matches!(name.as_str(), "trusted-click-element" | "set-cookie" | "set-cookie-reload" | "trusted-set-cookie"
            | "trusted-set-cookie-reload" | "set-local-storage-item" | "trusted-set-local-storage-item") {
            return None;
        }
        let (mut yes, mut no) = (Vec::new(), Vec::new());
        for site in sites.split(',').map(|x| x.trim().to_ascii_lowercase()).filter(|x| !x.is_empty()) {
            // expressions and rules for frames of other sites are left out
            if site.starts_with('/') || site.contains(">>") || site.contains('/') {
                continue;
            }
            match site.strip_prefix('~') {
                Some(x) => no.push(x.to_string()),
                None => yes.push(site),
            }
        }
        // never for all sites
        (!yes.is_empty() || exception).then_some((Rule { sites: yes, not: no, name, args }, exception))
    }

    fn applies(&self, host: &str) -> bool {
        self.sites.iter().any(|x| matches(x, host)) && !self.not.iter().any(|x| matches(x, host))
    }

    fn arg(&self, i: usize) -> &str {
        self.args.get(i).map_or("", String::as_str)
    }

    /// value behind the option of that name
    fn option(&self, from: usize, name: &str) -> &str {
        self.args.iter().skip(from).position(|x| x == name).map_or("", |i| self.arg(from + i + 1))
    }
}

impl Answers {
    pub fn load(lines: &[&str]) -> Answers {
        let mut result = Answers::default();
        for (rule, exception) in lines.iter().filter_map(|x| Rule::parse(x)) {
            if exception {
                result.exceptions.push(rule);
                continue;
            }
            for site in &rule.sites {
                let key = if site.ends_with(".*") { "*".into() } else { key(site) };
                let list = result.index.entry(key).or_default();
                if list.last() != Some(&result.rules.len()) {
                    list.push(result.rules.len());
                }
            }
            result.rules.push(rule);
        }
        result
    }

    pub fn count(&self) -> usize {
        self.rules.len()
    }

    /// the script for a server, None without a rule
    pub fn script(&self, host: &str) -> Option<String> {
        let host = host.trim_end_matches('.');
        let (mut cookies, mut storage, mut clicks) = (Vec::new(), Vec::new(), Vec::new());
        let numbers = [key(host), "*".into()].iter().filter_map(|x| self.index.get(x)).flatten().copied().collect::<Vec<_>>();
        for rule in numbers.iter().map(|i| &self.rules[*i]).filter(|x| x.applies(host)).take(MAX_RULES) {
            if self.exceptions.iter().any(|x| x.name == rule.name && x.args == rule.args && (x.sites.is_empty() || x.applies(host))) {
                continue;
            }
            match rule.name.as_str() {
                "trusted-click-element" => {
                    let text = rule.arg(0);
                    let separator = text.chars().next().filter(|c| matches!(c, ';' | '|'));
                    let steps: Vec<&str> = text.trim_start_matches([';', '|']).split(separator.unwrap_or(',')).map(str::trim)
                        .filter(|x| !x.is_empty()).collect();
                    let conditions: Vec<&str> = rule.arg(1).split(',').map(str::trim).filter(|x| !x.is_empty()).collect();
                    let known = |x: &&str| matches!(x.trim_start_matches('!').split(':').next(), Some("cookie" | "localStorage"));
                    if !steps.is_empty() && conditions.iter().all(known) {
                        clicks.push(serde_json::json!([steps, conditions, rule.arg(2).parse::<u32>().unwrap_or(0).min(10_000)]));
                    }
                }
                "set-local-storage-item" | "trusted-set-local-storage-item" => {
                    // names for "delete" and the like are no answers
                    if !rule.arg(1).starts_with("$remove") {
                        let value = if rule.arg(1) == "emptyArr" { "[]" } else if rule.arg(1) == "emptyObj" { "{}" } else { rule.arg(1) };
                        storage.push(serde_json::json!([rule.arg(0), value]));
                    }
                }
                name => {
                    let trusted = name.starts_with("trusted");
                    let (path, options) = if trusted { (rule.arg(3), 4) } else { (rule.arg(2), 3) };
                    let days = match (trusted, rule.arg(2)) {
                        (true, "1day") => 1,
                        (true, "1year") => 365,
                        _ => 0,
                    };
                    let again = name.ends_with("-reload") || rule.option(options, "reload") == "1";
                    if !rule.arg(1).starts_with("$remove") {
                        cookies.push(serde_json::json!([rule.arg(0), rule.arg(1), path, rule.option(options, "domain"), again, days]));
                    }
                }
            }
        }
        if cookies.is_empty() && storage.is_empty() && clicks.is_empty() {
            return None;
        }
        let data = serde_json::json!({"cookies": cookies, "storage": storage, "clicks": clicks});
        Some(format!("{}({data});\n", SCRIPT.trim_end()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting() {
        assert_eq!(arguments(r#"x, button[data-id="save"], , 1000"#), ["x", r#"button[data-id="save"]"#, "", "1000"]);
        assert_eq!(arguments(r#"x, name, '{"a":1,"b":[2,3]}', 1year"#), ["x", "name", r#"{"a":1,"b":[2,3]}"#, "1year"]);
        assert_eq!(arguments(r"x, a\, b, c"), ["x", "a, b", "c"]);
        assert_eq!(arguments(r#"x, "a" b, c"#), ["x", r#""a" b"#, "c"]);
    }

    #[test]
    fn sites() {
        for (site, host, expected) in [("web.de", "web.de", true), ("web.de", "plus.web.de", true), ("web.de", "myweb.de", false),
            ("crocs.*", "www.crocs.de", true), ("crocs.*", "crocs.co.uk", true), ("crocs.*", "crocs.evil.example.org", false),
            ("crocs.*", "xcrocs.de", false)] {
            assert_eq!(matches(site, host), expected, "{site} {host}");
        }
    }

    #[test]
    fn scripts() {
        let answers = Answers::load(&[
            r#"web.de##+js(trusted-click-element, button[data-id="save-all-pur"], , 1000)"#,
            "plus.web.de##+js(trusted-click-element, when-visible:button#save-all-pur)",
            "shop.example,~intern.shop.example##+js(trusted-set-cookie, consent, '{\"x\":false}', 1year, , reload, 1, domain, shop.example)",
            "shop.example##+js(set-local-storage-item, seen, true)",
            r"steps.example##+js(trusted-click-element, a.more\, 500\, button.no, !cookie:done)",
            "off.example##+js(set-cookie, a, 1)", "off.example#@#+js(set-cookie, a, 1)",
            "##+js(set-cookie, all, 1)", "other.example##+js(set, x, true)", "parent.example>>##+js(set-cookie, a, 1)",
        ]);
        let script = |x| answers.script(x).unwrap_or_default();
        assert!(script("web.de").ends_with("({\"clicks\":[[[\"button[data-id=\\\"save-all-pur\\\"]\"],[],1000]],\"cookies\":[],\"storage\":[]});\n"));
        assert!(script("plus.web.de").contains("when-visible:button#save-all-pur") && script("plus.web.de").contains("data-id"));
        assert!(script("www.shop.example").contains(r#""cookies":[["consent","{\"x\":false}","","shop.example",true,365]],"storage":[["seen","true"]]"#));
        assert!(!script("intern.shop.example").contains("consent"));
        assert!(script("steps.example").contains(r#"[["a.more","500","button.no"],["!cookie:done"],0]"#));
        for host in ["off.example", "other.example", "parent.example", "any.example"] {
            assert!(answers.script(host).is_none(), "{host}");
        }
    }
}
