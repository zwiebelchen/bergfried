//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Use of cloud services in decrypted traffic: which service a request belongs
//! to, whether a file is uploaded, and what the rules say about it. Counts per
//! day, service and client what was used.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::icap::Head;
use crate::rules::{inside, Who};

/// days and clients per service that are kept
const DAYS: u64 = 31;
const MAX_CLIENTS: usize = 2000;

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct Settings {
    /// name of a server, perhaps with the beginning of a path -> service
    domains: BTreeMap<String, String>,
    rules: Vec<Rule>,
    /// from this size on every body is a file, whatever it says it is
    min: u64,
    pub events: String,
    pub usage: String,
}

/// the first one that fits decides
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Rule {
    id: String,
    name: String,
    services: Vec<String>,
    /// only uploads, not every use
    upload: bool,
    /// only when it is larger than this
    limit: u64,
    action: String,
    networks: Vec<String>,
    /// users, groups or devices are among the chosen, their addresses are in the file of rules::Who
    users: bool,
}

#[derive(Debug, PartialEq)]
pub struct Decision {
    pub rule: String,
    pub block: bool,
}

/// a request to a cloud service
#[derive(Debug, PartialEq)]
pub struct Visit {
    pub service: String,
    pub upload: bool,
    /// None: the client does not say it
    pub size: Option<u64>,
}

impl Settings {
    pub fn load(filename: &str) -> Settings {
        if filename.is_empty() {
            return Settings::default();
        }
        std::fs::read_to_string(filename).map_err(|e| e.to_string()).and_then(|x| serde_json::from_str(&x).map_err(|e| e.to_string())).unwrap_or_else(|e| {
            eprintln!("{filename}: {e}");
            Settings::default()
        })
    }

    pub fn active(&self) -> bool {
        !self.domains.is_empty()
    }

    pub fn count(&self) -> usize {
        self.rules.len()
    }

    fn service(&self, host: &str, path: &str) -> Option<&String> {
        let mut name = host.trim_end_matches('.');
        loop {
            // "www.googleapis.com/upload/drive": only a part of a server that does other things, too
            let with_path = self.domains.range(format!("{name}/")..format!("{name}0")).filter(|x| path.starts_with(&x.0[name.len()..])).map(|x| x.1).next_back();
            if let Some(x) = with_path.or(self.domains.get(name)) {
                return Some(x);
            }
            name = name.split_once('.')?.1;
        }
    }

    pub fn visit(&self, method: &str, host: &str, path: &str, head: &Head, body: bool) -> Option<Visit> {
        let service = self.service(host, path)?.clone();
        let size = if body { head.get("Content-Length").and_then(|x| x.trim().parse().ok()) } else { Some(0) };
        let kind = head.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        let writes = matches!(method, "POST" | "PUT" | "PATCH") && body && size != Some(0);
        // texts and answers of the programs of a page are small and have one of these types
        let talk = ["application/json", "application/x-www-form-urlencoded", "text/plain", "application/x-protobuf", "application/grpc", "application/csp-report", "application/reports+json"]
            .iter().any(|x| kind.starts_with(x)) || kind.is_empty();
        let large = size.is_none_or(|x| x >= self.min);
        let upload = writes && (large || !talk && (!kind.starts_with("multipart/") || size.is_none_or(|x| x > 4096)) && size.is_none_or(|x| x > 512));
        Some(Visit { service, upload, size })
    }

    pub fn decide(&self, client: IpAddr, visit: &Visit, who: &Who) -> Option<Decision> {
        let rule = self.rules.iter().find(|x| x.services.contains(&visit.service) && (visit.upload || !x.upload)
            // unknown is larger: the limit can not be avoided by not telling the size
            && (x.limit == 0 || visit.size.is_none_or(|s| s > x.limit))
            && (x.networks.is_empty() && !x.users || inside(&x.networks, Some(client)) || who.has(&format!("cloud:{}", x.id), Some(client))))?;
        (rule.action != "allow").then(|| Decision { rule: rule.name.clone(), block: rule.action == "block" })
    }
}

#[derive(Default, Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Used {
    pub requests: u64,
    pub uploads: u64,
    pub bytes: u64,
    pub blocked: u64,
    pub last: u64,
}

/// day (since 1970) -> service -> client
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Usage(BTreeMap<u64, BTreeMap<String, BTreeMap<String, Used>>>);

impl Usage {
    pub fn load(filename: &str) -> Usage {
        std::fs::read_to_string(filename).ok().and_then(|x| serde_json::from_str(&x).ok()).unwrap_or_default()
    }

    pub fn save(&self, filename: &str) -> std::io::Result<()> {
        let tmp = format!("{filename}.tmp");
        std::fs::write(&tmp, serde_json::to_string(self)?)?;
        std::fs::rename(&tmp, filename)
    }

    pub fn add(&mut self, now: u64, client: IpAddr, visit: &Visit, blocked: bool) {
        let day = now / 86400;
        if !self.0.contains_key(&day) {
            self.0.retain(|x, _| x + DAYS > day);
        }
        let clients = self.0.entry(day).or_default().entry(visit.service.clone()).or_default();
        let name = client.to_canonical().to_string();
        if clients.len() >= MAX_CLIENTS && !clients.contains_key(&name) {
            return;
        }
        let entry = clients.entry(name).or_default();
        entry.requests += 1;
        entry.last = now;
        entry.blocked += u64::from(blocked);
        if visit.upload && !blocked {
            entry.uploads += 1;
            entry.bytes += visit.size.unwrap_or(0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(fields: &[(&str, &str)]) -> Head {
        let mut head = Head::default();
        for (k, v) in fields {
            head.set(k, v);
        }
        head
    }

    fn settings() -> Settings {
        serde_json::from_str(r#"{"min": 262144, "domains": {"dropbox.com": "dropbox", "mail.google.com": "gmail", "www.googleapis.com/upload/drive": "googledrive", "docs.google.com": "googledrive"},
            "rules": [{"id": "a", "name": "Staff", "services": ["dropbox"], "upload": true, "action": "allow", "users": true},
                      {"id": "b", "name": "No uploads", "services": ["dropbox", "gmail"], "upload": true, "action": "block", "networks": ["10.0.0.0/8"]},
                      {"id": "c", "name": "Large", "services": ["googledrive"], "upload": true, "limit": 1000000, "action": "report"},
                      {"id": "d", "name": "Mail", "services": ["gmail"], "action": "report", "networks": ["10.0.0.7"]}]}"#).unwrap()
    }

    #[test]
    fn services() {
        let s = settings();
        for (host, path, expected) in [("www.dropbox.com", "/", Some("dropbox")), ("dropbox.com", "/", Some("dropbox")), ("notdropbox.com", "/", None), ("mail.google.com", "/x", Some("gmail")),
                ("www.google.com", "/", None), ("www.googleapis.com", "/upload/drive/v3/files", Some("googledrive")), ("www.googleapis.com", "/oauth2/v1/certs", None), ("com", "/", None)] {
            assert_eq!(s.service(host, path).map(String::as_str), expected, "{host}{path}");
        }
    }

    #[test]
    fn uploads() {
        let s = settings();
        for (method, kind, size, expected) in [("GET", "", None, false), ("POST", "application/json", Some("900"), false), ("POST", "application/json", Some("900000"), true),
                ("PUT", "application/octet-stream", Some("90000"), true), ("PUT", "image/png", Some("2000"), true), ("POST", "multipart/form-data; boundary=x", Some("300"), false),
                ("POST", "multipart/form-data; boundary=x", Some("30000"), true), ("POST", "application/octet-stream", None, true), ("POST", "text/plain;charset=UTF-8", Some("5000"), false),
                ("POST", "application/octet-stream", Some("0"), false)] {
            let mut fields = vec![("Content-Type", kind)];
            fields.extend(size.map(|x| ("Content-Length", x)));
            assert_eq!(s.visit(method, "www.dropbox.com", "/", &head(&fields), method != "GET").unwrap().upload, expected, "{method} {kind} {size:?}");
        }
    }

    #[test]
    fn decisions() {
        let s = settings();
        let file = std::env::temp_dir().join(format!("cloud-{}.json", std::process::id()));
        std::fs::write(&file, r#"{"cloud:a": {"users": ["10.0.0.5/32"]}}"#).unwrap();
        let who = Who::load(file.to_str().unwrap());
        std::fs::remove_file(&file).unwrap();
        let decide = |client: &str, service: &str, upload, size| s.decide(client.parse().unwrap(), &Visit { service: service.into(), upload, size }, &who).map(|x| (x.rule, x.block));
        let some = |x: &str, block| Some((x.to_string(), block));
        assert_eq!(decide("10.0.0.6", "dropbox", true, Some(9)), some("No uploads", true));
        assert_eq!(decide("10.0.0.5", "dropbox", true, Some(9)), None);
        assert_eq!(decide("10.0.0.6", "dropbox", false, Some(0)), None);
        assert_eq!(decide("192.168.1.1", "dropbox", true, Some(9)), None);
        assert_eq!(decide("10.0.0.7", "gmail", false, Some(0)), some("Mail", false));
        assert_eq!(decide("::ffff:10.0.0.7", "gmail", true, Some(9)), some("No uploads", true));
        assert_eq!(decide("10.0.0.7", "googledrive", true, Some(1000)), None);
        assert_eq!(decide("10.0.0.7", "googledrive", true, None), some("Large", false));
    }

    #[test]
    fn usage() {
        let mut usage = Usage::default();
        let (client, visit) = ("10.0.0.5".parse().unwrap(), |upload| Visit { service: "dropbox".into(), upload, size: Some(100) });
        usage.add(86400, client, &visit(false), false);
        usage.add(86400 * 40, client, &visit(true), false);
        usage.add(86400 * 40 + 1, client, &visit(true), true);
        assert_eq!(usage.0.len(), 1);
        assert_eq!(usage.0[&40]["dropbox"]["10.0.0.5"], Used { requests: 2, uploads: 1, bytes: 100, blocked: 1, last: 86400 * 40 + 1 });
        let file = std::env::temp_dir().join(format!("usage-{}.json", std::process::id()));
        usage.save(file.to_str().unwrap()).unwrap();
        assert_eq!(Usage::load(file.to_str().unwrap()).0, usage.0);
        std::fs::remove_file(&file).unwrap();
        assert!(Usage::load("/missing").0.is_empty());
    }
}
