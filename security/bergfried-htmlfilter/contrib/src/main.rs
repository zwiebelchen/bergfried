//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! bergfried-icapd: filters web pages that the Squid web proxy has decrypted.
//!
//!   icap://127.0.0.1:1345/request   blocks advertisement requests, serves the
//!                                   style sheet of a site under its own name
//!   icap://127.0.0.1:1345/response  links that style sheet in pages, removes
//!                                   advertisements from YouTube answers
//!
//!   icap://127.0.0.1:1345/ips-request   shows both to Suricata (mirror.rs)
//!   icap://127.0.0.1:1345/ips-response
//!
//!   icap://127.0.0.1:1345/data-request  looks for data that must not leave (dlp.rs)
//!   icap://127.0.0.1:1345/files-response  copies downloads for the sandbox (files.rs)
//!
//! URL rules of the security policies answer with a page that says so.
//!
//! No script is ever added to a page, unless the administrator lets the filter
//! answer questions about cookies (answers.rs). Logged are blocked requests: the server
//! name, for URL rules also the client and the rule, never a full address.

/// answers the question whether somebody is of age (rules.rs, adult())
const AGE: &str = include_str!("age.js");

mod answers;
mod channels;
mod budget;
mod codec;
mod cloud;
mod dlp;
mod files;
#[cfg(test)]
mod fuzz;
mod html;
mod icap;
mod mirror;
mod phishing;
mod rules;
mod scan;
mod links;
mod urls;

use budget::Budget;
use dlp::Dlp;
use icap::{Head, Message};
use mirror::{Mirror, Verdict};
use rules::{Who, is_youtube, Config, Rules};
use urls::{Journal, UrlRules};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

const MAX_CONNECTIONS: usize = 1000;
/// answers changed as a whole (YouTube) are held in memory up to this size
const MAX_WHOLE: usize = 16 * 1024 * 1024;
const MAX_NAMES: usize = 5000;
/// content collected before it goes on together, when it waits for the intrusion prevention
const HOLD: usize = 256 * 1024;
const HOLD_TIME: Duration = Duration::from_millis(200);
/// memory for all uploads that are held back at the same time, and for those of one client
const MAX_HELD: usize = 256 * 1024 * 1024;
const MAX_HELD_CLIENT: usize = 104 * 1024 * 1024;
/// how long an upload waits for memory
const PATIENCE: Duration = Duration::from_secs(10);
const EMPTY_ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// what the filter did for one device
#[derive(Clone, Default, serde::Serialize)]
struct Client {
    pages: u64,
    blocked: u64,
    denied: u64,
    requests: u64,
    last: u64,
}

const MAX_CLIENTS: usize = 2000;

struct Service {
    clients: Mutex<HashMap<IpAddr, Client>>,
    rules: RwLock<Arc<Rules>>,
    urls: RwLock<Arc<UrlRules>>,
    dlp: RwLock<Arc<Dlp>>,
    cloud: RwLock<Arc<cloud::Settings>>,
    usage: Mutex<cloud::Usage>,
    /// uses of a service that were reported, one line in ten minutes is enough
    noted: Mutex<HashMap<(IpAddr, String, String), Instant>>,
    who: RwLock<Who>,
    fakes: phishing::Memory,
    found: AtomicU64,
    memory: Budget,
    scans: Budget,
    turns: Budget,
    uploads: AtomicU64,
    leaks: AtomicU64,
    leaks_blocked: AtomicU64,
    unchecked: AtomicU64,
    mirror: RwLock<Arc<Mirror>>,
    journal: Journal,
    denied: AtomicU64,
    connections: AtomicUsize,
    pages: AtomicU64,
    blocked: AtomicU64,
    videos: AtomicU64,
    names: Mutex<HashMap<String, u64>>,
}

/// "https://host[:port]" and host name of an absolute address
fn split_url(url: &str) -> Option<(&str, String, &str)> {
    let start = url.find("://")? + 3;
    if !matches!(&url[..start], "http://" | "https://") {
        return None;
    }
    let end = url[start..].find(['/', '?', '#']).map_or(url.len(), |x| x + start);
    let site = &url[start..end];
    if site.is_empty() || !site.bytes().all(|c| c.is_ascii_alphanumeric() || b".-:[]_".contains(&c)) {
        return None;
    }
    let host = match site.rsplit_once(':') {
        Some((x, port)) if port.bytes().all(|c| c.is_ascii_digit()) => x,
        _ => site,
    };
    Some((&url[..end], host.to_ascii_lowercase(), &url[end..]))
}

/// address as the filter lists expect it, without a port
fn plain_url(url: &str) -> String {
    match split_url(url) {
        Some((site, host, path)) => format!("{}://{host}{path}", if site.starts_with("https:") { "https" } else { "http" }),
        None => url.to_string(),
    }
}

fn request_line(head: &Head) -> Option<(&str, &str)> {
    let mut words = head.start.split(' ');
    Some((words.next()?, words.next()?))
}

fn media_type(head: &Head) -> String {
    head.get("Content-Type").unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

/// is a page (or frame) loaded, not data requested by a script?
fn is_navigation(request: &Head) -> bool {
    match request.get("Sec-Fetch-Dest") {
        Some(x) => matches!(x, "document" | "iframe" | "frame"),
        // plain HTTP and old browsers
        None => request.get("X-Requested-With").is_none() && request.get("Accept").is_some_and(|x| x.contains("text/html")),
    }
}

fn accepts_gzip(request: &Head) -> bool {
    request.get("Accept-Encoding").is_some_and(|x| {
        x.split(',').any(|x| {
            let mut x = x.trim().split(';');
            x.next().is_some_and(|n| n.trim().eq_ignore_ascii_case("gzip"))
                && !x.any(|q| matches!(q.trim(), "q=0" | "q=0.0" | "q=0.00" | "q=0.000"))
        })
    })
}

/// Suricata can not look into answers packed with br or zstd: ask the server for others
fn only_gzip(request: &mut Head) -> bool {
    let Some(value) = request.get("Accept-Encoding").map(str::to_string) else { return false };
    let name = |x: &str| x.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let known: Vec<&str> = value.split(',').map(str::trim).filter(|x| matches!(name(x).as_str(), "gzip" | "identity")).collect();
    if known.len() == value.split(',').count() {
        return false;
    }
    request.set("Accept-Encoding", &if known.is_empty() { "identity".into() } else { known.join(", ") });
    request.remove("Available-Dictionary");
    true
}

/// request type names of the filter engine
fn kind_of(destination: &str) -> Option<&'static str> {
    Some(match destination {
        "document" | "" => return None,
        "iframe" | "frame" => "subdocument",
        "script" | "worker" | "sharedworker" | "serviceworker" | "audioworklet" | "paintworklet" => "script",
        "style" => "stylesheet",
        "image" => "image",
        "font" => "font",
        "audio" | "video" | "track" => "media",
        "object" | "embed" => "object",
        "empty" => "xmlhttprequest",
        _ => "other",
    })
}

/// a connection of Squid that can tell whether more is about to come
trait Source: BufRead {
    fn soon(&mut self, wait: Duration) -> bool;
}

impl Source for BufReader<TcpStream> {
    fn soon(&mut self, wait: Duration) -> bool {
        if !self.buffer().is_empty() {
            return true;
        }
        let _ = self.get_ref().set_read_timeout(Some(wait));
        let found = self.fill_buf().is_ok();
        let _ = self.get_ref().set_read_timeout(None);
        found
    }
}

impl Service {
    fn current(&self) -> Arc<Rules> {
        self.rules.read().unwrap().clone()
    }

    fn connection(&self, stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(Duration::from_secs(300)))?;
        let mut reader = BufReader::with_capacity(32 * 1024, stream.try_clone()?);
        let mut writer = BufWriter::with_capacity(32 * 1024, stream);
        while let Some(mut message) = icap::read_message(&mut reader)? {
            let rules = self.current();
            let inspect = message.icap.start.contains("/ips-");
            match message.method.as_str() {
                "OPTIONS" => {
                    let method = if message.icap.start.contains("request ") { "REQMOD" } else { "RESPMOD" };
                    write!(writer, "ICAP/1.0 200 OK\r\nMethods: {method}\r\nService: Bergfried HTML filter\r\n\
                        ISTag: \"{}\"\r\nMax-Connections: {MAX_CONNECTIONS}\r\nOptions-TTL: 300\r\nAllow: 204\r\n\
                        Preview: 0\r\nTransfer-Preview: *\r\nEncapsulated: null-body=0\r\n\r\n", rules.version)?;
                    writer.flush()?;
                }
                "REQMOD" if inspect => self.inspect_request(&rules, &mut message, &mut reader, &mut writer)?,
                "RESPMOD" if inspect => self.inspect_response(&rules, &mut message, &mut reader, &mut writer)?,
                "REQMOD" if message.icap.start.contains("/data-") => self.data(&rules, &mut message, &mut reader, &mut writer)?,
                "RESPMOD" if message.icap.start.contains("/files-") => self.files(&rules, &mut message, &mut reader, &mut writer)?,
                "RESPMOD" if message.icap.start.contains("/scan-") => {
                    if rules.config.scan.is_empty() {
                        icap::unchanged(&mut message, &mut reader, &mut writer, &rules.version)?;
                    } else {
                        let client = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok()).unwrap_or(IpAddr::from([0, 0, 0, 0]));
                        if !scan::relay(&rules.config.scan, &mut message, &mut reader, &mut writer, &rules.version, self.scans.share(client))? {
                            return Ok(());
                        }
                    }
                }
                "REQMOD" => self.request(&rules, &mut message, &mut reader, &mut writer)?,
                "RESPMOD" => self.response(&rules, &mut message, &mut reader, &mut writer)?,
                _ => {
                    writer.write_all(b"ICAP/1.0 405 Method not allowed\r\nConnection: close\r\nEncapsulated: null-body=0\r\n\r\n")?;
                    return writer.flush();
                }
            }
        }
        Ok(())
    }

    /// answer a request instead of the web server
    fn answer(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write,
              status: &str, fields: &[(&str, &str)], body: &[u8]) -> io::Result<()> {
        while message.body.read(reader, writer)?.is_some() {}
        let mut head = Head { start: format!("HTTP/1.1 {status}"), fields: vec![] };
        for (k, v) in fields {
            head.set(k, v);
        }
        head.set("Content-Length", &body.len().to_string());
        icap::write_head(writer, &rules.version, "res", &head, !body.is_empty())?;
        if !body.is_empty() {
            icap::write_chunk(writer, body)?;
            icap::write_end(writer)?;
        }
        Ok(())
    }

    fn request(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write) -> io::Result<()> {
        let Some(mut request) = message.request.clone() else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        let Some((method, url)) = request_line(&request).map(|(m, u)| (m.to_string(), u.to_string())) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        let Some((_, host, path)) = split_url(&url) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        if path.strip_prefix("/.bergfried-").is_some_and(|x| x.split('/').next() == Some(&rules.config.token)) {
            if let Some((_, digest)) = path.split_once("/held/") {
                return self.held(rules, message, reader, writer, &request, &host, digest);
            }
            let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
            if path.ends_with("/form") && method == "POST" {
                let found = client.and_then(|x| self.fakes.appeared(x, &host));
                let stop = found.is_some() && rules.brands.mode != phishing::Mode::Report;
                if let (Some(client), Some((finding, place))) = (client, found) {
                    self.fake(rules, client, &host, &place, finding, stop);
                }
                return self.answer(rules, message, reader, writer, if stop { "205 Reset Content" } else { "204 No Content" }, &[("Cache-Control", "no-store")], b"");
            }
            if let Some((_, rest)) = path.split_once("/trust/") {
                let (key, place) = rest.split_once('?').unwrap_or((rest, "/"));
                // a click of a person, no script and no picture of another page
                let person = rules.brands.mode == phishing::Mode::Warn && method == "GET" && matches!(request.get("Sec-Fetch-Dest"), None | Some("document"));
                let trusted = client.filter(|_| person).and_then(|x| self.fakes.trust(x, &host, key));
                if let (Some(client), Some(finding)) = (client, trusted) {
                    self.note(rules, client, &host, &format!("opened anyway: {}", finding.text()), false);
                }
                let place = if place.starts_with('/') && !place[1..].starts_with(['/', '\\']) { place } else { "/" };
                return self.answer(rules, message, reader, writer, "302 Found", &[("Location", place), ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer")], b"");
            }
            if path.ends_with("-form.js") {
                let script = phishing::script(&format!("/.bergfried-{}/form", rules.config.token));
                return self.answer(rules, message, reader, writer, "200 OK", &[("Content-Type", "text/javascript; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")], script.as_bytes());
            }
            if path.ends_with(".js") {
                let mut script = rules.answers.script(&host).unwrap_or_default();
                let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
                if path.ends_with("-age.js") {
                    if !rules.answers_for(client, &self.who.read().unwrap()) {
                        script.clear();
                    }
                    if rules.adult(client, &self.who.read().unwrap()) {
                        script.push_str(&format!("{}({});\n", AGE.trim_end(), rules.config.age_limit));
                    }
                }
                let fields = [("Content-Type", "text/javascript; charset=utf-8"), ("Cache-Control", "private, max-age=86400"),
                              ("X-Content-Type-Options", "nosniff")];
                return self.answer(rules, message, reader, writer, "200 OK", &fields, script.as_bytes());
            }
            let css = rules.css(&host);
            let gzip = accepts_gzip(&request);
            let mut fields = vec![
                ("Content-Type", "text/css; charset=utf-8"),
                ("Cache-Control", "private, max-age=86400"),
                ("Vary", "Accept-Encoding"),
                ("X-Content-Type-Options", "nosniff"),
            ];
            if gzip {
                fields.push(("Content-Encoding", "gzip"));
            }
            return self.answer(rules, message, reader, writer, "200 OK", &fields, if gzip { &css.gzip } else { &css.plain });
        }
        let urls = self.urls.read().unwrap().clone();
        let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
        self.count(client, |x| x.requests += 1);
        if let Some(verdict) = client.and_then(|x| urls.blocked(x, &host, path)) {
            self.count(client, |x| x.denied += 1);
            self.denied.fetch_add(1, Relaxed);
            self.journal.write(&rules.config.url_events, now(), client.unwrap(), &host, &verdict);
            let page = if is_navigation(&request) {
                let language = request.get("Accept-Language").unwrap_or("");
                if verdict.malicious { urls::malicious_page(&host, verdict.rule, language) } else { urls::page(&host, verdict.policy, language) }
            } else {
                String::new()
            };
            let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
            return self.answer(rules, message, reader, writer, "403 Forbidden", &fields, page.as_bytes());
        }
        let channels = is_youtube(&host) && !rules.exempt(&host) && rules.channels_for(client, &self.who.read().unwrap());
        let filtered = !rules.exempt(&host) && rules.filters(client, &self.who.read().unwrap());
        if !filtered && !channels {
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        if let (Some(client), true) = (client, filtered && rules.brands.active()) {
            if let Some((finding, key)) = self.fakes.known(client, &host, path) {
                if rules.brands.mode != phishing::Mode::Report {
                    return self.warn(rules, message, reader, writer, &request, client, &host, path, &finding, &key);
                }
                if message.body.present {
                    self.note(rules, client, &host, &format!("data sent: {}", finding.text()), false);
                }
            }
        }
        if filtered && rules.blocks_requests() {
            // without a known page rules can not be judged, such requests pass
            let source = request.get("Referer").or(request.get("Origin")).unwrap_or("").to_string();
            if let (Some(kind), Some((_, page, _))) = (request.get("Sec-Fetch-Dest").and_then(kind_of), split_url(&source)) {
                if !rules.exempt(&page) && rules.should_block(&plain_url(&url), &plain_url(&source), kind, &method.to_ascii_lowercase()) {
                    self.blocked.fetch_add(1, Relaxed);
                    self.count(client, |x| x.blocked += 1);
                    let mut names = self.names.lock().unwrap();
                    if names.len() < MAX_NAMES || names.contains_key(&host) {
                        *names.entry(host).or_default() += 1;
                    }
                    drop(names);
                    let fields = [("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
                    return self.answer(rules, message, reader, writer, "403 Forbidden", &fields, b"");
                }
            }
        }
        // ask only for encodings that the response filter understands
        let wanted = ((rules.hides_elements() || rules.answers.count() > 0 || rules.config.age || rules.brands.active()) && is_navigation(&request)) || (rules.config.youtube && is_youtube(&host)) || channels;
        if wanted {
            if let Some(value) = request.get("Accept-Encoding").map(str::to_string) {
                let known: Vec<&str> = value.split(',').map(str::trim)
                    .filter(|x| matches!(x.split(';').next().unwrap_or("").trim().to_ascii_lowercase().as_str(), "gzip" | "br" | "identity"))
                    .collect();
                if known.len() != value.split(',').count() {
                    request.set("Accept-Encoding", &if known.is_empty() { "identity".into() } else { known.join(", ") });
                    request.remove("Available-Dictionary");
                    return icap::copy(message, reader, writer, &rules.version, "req", &request, Vec::new());
                }
            }
        }
        icap::unchanged(message, reader, writer, &rules.version)
    }

    fn response(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write) -> io::Result<()> {
        let (Some(request), Some(response)) = (message.request.clone(), message.response.clone()) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        let status: u16 = response.start.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        let target = request_line(&request).and_then(|(m, u)| split_url(u).map(|(site, host, path)| (m, u, site, host, path)));
        let decoder = codec::Decoder::new(response.get("Content-Encoding"));
        let (Some((method, url, site, host, path)), Some(decoder)) = (target, decoder) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
        let filtered = rules.filters(client, &self.who.read().unwrap());
        let channels = is_youtube(&host) && rules.channels_for(client, &self.who.read().unwrap());
        if !message.body.present || status < 200 || matches!(status, 204 | 205 | 206 | 304) || rules.exempt(&host)
            || !filtered && !channels || method == "HEAD" || response.get("Content-Range").is_some()
        {
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        let kind = media_type(&response);
        let video = filtered && rules.config.youtube && is_youtube(&host);
        let charset = response.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        let page = filtered && kind == "text/html" && is_navigation(&request) && !charset.contains("utf-16") && !charset.contains("utf-32")
            && !response.get("Content-Disposition").is_some_and(|x| x.trim().to_ascii_lowercase().starts_with("attachment"));
        let answers = page && rules.answers.count() > 0 && rules.answers_for(client, &self.who.read().unwrap()) && rules.answers.script(&host).is_some();
        let adult = page && rules.adult(client, &self.who.read().unwrap());
        let policy = response.get("Content-Security-Policy").unwrap_or("").to_string();
        let link = (page && (rules.hides_elements() || answers || adult)).then(|| {
            let folder = format!("{site}/.bergfried-{}/", rules.config.token);
            let mut text = String::new();
            if rules.hides_elements() {
                text.push_str(&format!("<link rel=\"stylesheet\" href=\"{folder}{}.css\">", rules.version));
            }
            if answers || adult {
                let nonce = html::nonce(&policy).map(|x| format!(" nonce=\"{x}\"")).unwrap_or_default();
                text.push_str(&format!("<script{nonce} src=\"{folder}{}{}.js\"></script>", rules.version, if adult { "-age" } else { "" }));
            }
            (text, folder)
        });
        let whole = video && (page || (kind == "application/json" && rules.replaces(&plain_url(url))));
        let guard = (channels && (kind == "text/html" || kind == "application/json")).then_some(client).flatten();
        let watch = client.filter(|x| page && rules.brands.active() && !rules.brands.genuine(&host) && !self.fakes.trusts(*x, &host)).map(|client| {
            let nonce = html::nonce(&policy).map(|x| format!(" nonce=\"{x}\"")).unwrap_or_default();
            Watch { client, host: &host, path, hold: rules.brands.suspicious(&host), language: request.get("Accept-Language").unwrap_or(""),
                    script: format!("<script{nonce} src=\"{site}/.bergfried-{}/{}-form.js\"></script>", rules.config.token, rules.version) }
        });
        if link.is_none() && !whole && guard.is_none() && watch.is_none() {
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        if page {
            self.count(client, |x| x.pages += 1);
        }
        let encoded = response.get("Content-Encoding").is_some_and(|x| !x.trim().is_empty() && !x.eq_ignore_ascii_case("identity"));
        let gzip = encoded && accepts_gzip(&request);
        let mut head = response.clone();
        for name in ["Content-Length", "Content-Encoding", "Transfer-Encoding", "Accept-Ranges", "Content-MD5", "Digest",
                     "Content-Digest", "Repr-Digest"] {
            head.remove(name);
        }
        if gzip {
            head.set("Content-Encoding", "gzip");
        }
        if let Some((_, folder)) = &link {
            for (name, value) in head.fields.iter_mut() {
                if name.eq_ignore_ascii_case("Content-Security-Policy") {
                    *value = html::allow_style(value, folder);
                    if answers || adult {
                        *value = html::allow_script(value, folder);
                    }
                }
            }
        }
        let link = link.map(|x| x.0);
        let changed = Changed { head, original: response, gzip, decoder };
        if whole || guard.is_some() {
            let task = Task { url, host: &host, page, video: whole, html: kind == "text/html", language: request.get("Accept-Language").unwrap_or(""), guard };
            self.whole(rules, message, reader, writer, changed, task, link)
        } else {
            self.stream(rules, message, reader, writer, changed, &link.unwrap_or_default(), watch)
        }
    }

    /// Add the link while the page arrives. Until the place is found the
    /// original is kept, so anything unexpected passes unchanged.
    fn stream(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write,
              mut changed: Changed, link: &str, watch: Option<Watch>) -> io::Result<()> {
        let (mut raw, mut text) = (Vec::new(), Vec::new());
        let mut ended;
        let mut broken = false;
        let place = loop {
            let data = message.body.read(reader, writer)?;
            let eof = data.is_none();
            ended = eof;
            if let Some(data) = data {
                raw.extend_from_slice(&data);
                match changed.decoder.push(&data) {
                    Ok(x) => text.extend_from_slice(&x),
                    Err(_) => {
                        broken = true;
                        break None;
                    }
                }
            }
            match html::find_place(&text, eof) {
                html::Place::At(pos) => break Some(pos),
                html::Place::No => break None,
                html::Place::More => {}
            }
        };
        let mut link = link.to_string();
        if let Some(watch) = &watch {
            // only pages that are suspicious so far are held back until they are complete, the others go on at once
            if watch.hold || place.is_none() || rules.brands.judge(watch.host, &text).is_some() {
                while !ended && !broken && text.len() < phishing::MAX_PAGE {
                    match message.body.read(reader, writer)? {
                        None => ended = true,
                        Some(data) => {
                            raw.extend_from_slice(&data);
                            match changed.decoder.push(&data) {
                                Ok(x) => text.extend_from_slice(&x),
                                Err(_) => broken = true,
                            }
                        }
                    }
                }
                if let Some(finding) = rules.brands.judge(watch.host, &text) {
                    let stop = rules.brands.mode != phishing::Mode::Report;
                    if !finding.secret {
                        self.fakes.wait_for(watch.client, watch.host, watch.path, finding);
                        link.push_str(&watch.script);
                        let folder = format!("{}/", watch.script.split('"').rev().nth(1).and_then(|x| x.rsplit_once('/')).map_or("", |x| x.0));
                        for (name, value) in changed.head.fields.iter_mut() {
                            if name.eq_ignore_ascii_case("Content-Security-Policy") {
                                *value = html::allow_script(value, &folder);
                            }
                        }
                    } else {
                        self.fake(rules, watch.client, watch.host, watch.path, finding, stop);
                        if let Some((finding, key)) = self.fakes.known(watch.client, watch.host, watch.path).filter(|_| stop) {
                            let page = self.warning(rules, watch.host, watch.path, &finding, &key, watch.language);
                            let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
                            return self.answer(rules, message, reader, writer, "403 Forbidden", &fields, page.as_bytes());
                        }
                    }
                }
            }
        }
        let place = place.filter(|_| !broken);
        let Some(pos) = place else {
            return original(message, reader, writer, &rules.version, &changed.original, raw);
        };
        self.pages.fetch_add(1, Relaxed);
        drop(raw);
        // read along, what is found at the end holds for the next request: nothing entered there is sent
        let mut seen = watch.as_ref().filter(|x| !x.hold).map(|_| text.clone());
        let mut encoder = codec::Encoder::new(changed.gzip);
        text.splice(pos..pos, link.bytes());
        icap::write_head(writer, &rules.version, "res", &changed.head, true)?;
        icap::write_chunk(writer, &encoder.push(&text)?)?;
        writer.flush()?;
        while let Some(data) = message.body.read(reader, writer)? {
            let text = changed.decoder.push(&data)?;
            if let Some(seen) = seen.as_mut().filter(|x| x.len() < phishing::MAX_PAGE) {
                seen.extend_from_slice(&text);
            }
            icap::write_chunk(writer, &encoder.push(&text)?)?;
            writer.flush()?;
        }
        if let (Some(watch), Some(seen)) = (&watch, seen) {
            if let Some(finding) = rules.brands.judge(watch.host, &seen).filter(|x| x.secret) {
                self.fake(rules, watch.client, watch.host, watch.path, finding, false);
            }
        }
        icap::write_chunk(writer, &encoder.finish()?)?;
        icap::write_end(writer)
    }

    /// a page that is probably a fake
    fn fake(&self, rules: &Rules, client: IpAddr, host: &str, path: &str, finding: phishing::Finding, stopped: bool) {
        self.note(rules, client, host, &finding.text(), stopped);
        self.found.fetch_add(1, Relaxed);
        self.fakes.remember(&rules.brands, host, path, finding);
    }

    fn note(&self, rules: &Rules, client: IpAddr, host: &str, text: &str, stopped: bool) {
        if rules.config.url_events.is_empty() {
            return;
        }
        let mut noted = self.noted.lock().unwrap();
        let key = (client, host.to_string(), text.to_string());
        if noted.get(&key).is_some_and(|x| x.elapsed() < Duration::from_secs(600)) {
            return;
        }
        if noted.len() > 10_000 {
            noted.clear();
        }
        noted.insert(key, Instant::now());
        drop(noted);
        urls::append(&rules.config.url_events, &serde_json::json!({"time": now(), "src": client.to_canonical().to_string(), "host": host,
            "policy": "Fake sign-in pages", "rule": text, "action": if stopped { "block" } else { "alert" }}));
    }

    fn warning(&self, rules: &Rules, host: &str, path: &str, finding: &phishing::Finding, key: &str, language: &str) -> String {
        let onward = (rules.brands.mode == phishing::Mode::Warn).then(|| format!("/.bergfried-{}/trust/{key}?{}", rules.config.token, if path.starts_with('/') { path } else { "/" }));
        urls::phishing_page(host, &finding.brand, onward.as_deref(), language)
    }

    /// a request to an address that is known as a fake
    #[allow(clippy::too_many_arguments)]
    fn warn(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, request: &Head,
            client: IpAddr, host: &str, path: &str, finding: &phishing::Finding, key: &str) -> io::Result<()> {
        self.count(Some(client), |x| x.denied += 1);
        self.denied.fetch_add(1, Relaxed);
        self.note(rules, client, host, &finding.text(), true);
        let page = if is_navigation(request) { self.warning(rules, host, path, finding, key, request.get("Accept-Language").unwrap_or("")) } else { String::new() };
        let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
        self.answer(rules, message, reader, writer, "403 Forbidden", &fields, page.as_bytes())
    }

    /// Change an answer that has to be known completely (YouTube).
    #[allow(clippy::too_many_arguments)]
    fn whole(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write,
             mut changed: Changed, task: Task, link: Option<String>) -> io::Result<()> {
        let (mut raw, mut text) = (Vec::new(), Vec::new());
        let mut usable = true;
        while let Some(data) = message.body.read(reader, writer)? {
            raw.extend_from_slice(&data);
            match changed.decoder.push(&data) {
                Ok(x) => text.extend_from_slice(&x),
                Err(_) => usable = false,
            }
            if !usable || text.len() > MAX_WHOLE || raw.len() > MAX_WHOLE {
                usable = false;
                break;
            }
        }
        if let Some(client) = task.guard {
            let verdict = if usable { rules.channels.judge(&text) } else { channels::Video::Stop("?".into()) };
            if let channels::Video::Stop(name) = verdict {
                self.count(Some(client), |x| x.denied += 1);
                self.denied.fetch_add(1, Relaxed);
                let rule = format!("YouTube: {name}");
                self.journal.write(&rules.config.url_events, now(), client, task.host, &urls::Verdict { policy: "YouTube channels", rule: &rule, log: true, malicious: false });
                let (status, kind, body) = if task.html {
                    ("403 Forbidden", "text/html; charset=utf-8", urls::channel_page(task.host, &name, task.language))
                } else {
                    ("200 OK", "application/json; charset=utf-8", channels::player_answer(task.language))
                };
                let fields = [("Content-Type", kind), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
                return self.answer(rules, message, reader, writer, status, &fields, body.as_bytes());
            }
        }
        if !usable {
            return original(message, reader, writer, &rules.version, &changed.original, raw);
        }
        let mut text = if task.video { rules.youtube(&plain_url(task.url), task.page, text) } else { text };
        if task.video {
            self.videos.fetch_add(1, Relaxed);
        }
        if let (Some(link), html::Place::At(pos)) = (link, html::find_place(&text[..text.len().min(200_000)], true)) {
            text.splice(pos..pos, link.bytes());
            self.pages.fetch_add(1, Relaxed);
        }
        let mut encoder = codec::Encoder::new(changed.gzip);
        icap::write_head(writer, &rules.version, "res", &changed.head, true)?;
        icap::write_chunk(writer, &encoder.push(&text)?)?;
        icap::write_chunk(writer, &encoder.finish()?)?;
        icap::write_end(writer)
    }

    fn inspect_request(&self, rules: &Rules, message: &mut Message, reader: &mut impl Source, writer: &mut impl Write) -> io::Result<()> {
        let mirror = self.mirror.read().unwrap().clone();
        let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
        let request = message.request.clone();
        let host = request.as_ref().and_then(request_line).and_then(|(_, x)| split_url(x)).map(|x| x.1);
        let (Some(client), Some(request), Some(host), true) = (client, request, host, mirror.active()) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        if let Some(rule) = mirror.banned(client, &host) {
            return self.attack(rules, message, reader, writer, &request, &host, &rule);
        }
        let required = rules.config.ips_required;
        if !mirror.watching() && (required || mirror.inline()) {
            // waiting for a Suricata that is not there would only cost time
            return if required {
                self.failed(rules, message, reader, writer, &request, &host)
            } else {
                icap::unchanged(message, reader, writer, &rules.version)
            };
        }
        let mut request = request;
        let changed = only_gzip(&mut request);
        let mut connection = mirror.connect(client, &host);
        let (head, chunked) = mirror::request_head(&request, message.body.present);
        connection.client(&head);
        if !message.body.present {
            // answered at once, so that rules for requests do not wait for the server
            connection.server(EMPTY_ANSWER);
            if mirror.inline() {
                connection.close();
                match connection.verdict() {
                    Verdict::Pass => {}
                    Verdict::Silent if !required => {}
                    x => return self.stopped(rules, message, reader, writer, &request, &host, x, &connection.rule()),
                }
            }
            if changed {
                return icap::copy(message, reader, writer, &rules.version, "req", &request, Vec::new());
            }
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        match self.tee(message, reader, writer, &rules.version, "req", &request, &mut connection, chunked, required)? {
            Verdict::Pass => Ok(()),
            x => self.stopped(rules, message, reader, writer, &request, &host, x, &connection.rule()),
        }
    }

    fn inspect_response(&self, rules: &Rules, message: &mut Message, reader: &mut impl Source, writer: &mut impl Write) -> io::Result<()> {
        let mirror = self.mirror.read().unwrap().clone();
        let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
        let request = message.request.clone();
        let host = request.as_ref().and_then(request_line).and_then(|(_, x)| split_url(x)).map(|x| x.1);
        let (Some(client), Some(request), Some(response), Some(host), true) =
            (client, request, message.response.clone(), host, mirror.active()) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        let required = rules.config.ips_required;
        if mirror.inline() && !mirror.watching() {
            return if required {
                self.failed(rules, message, reader, writer, &request, &host)
            } else {
                icap::unchanged(message, reader, writer, &rules.version)
            };
        }
        // found out while the server was working on its answer
        if let Some(rule) = mirror.banned(client, &host) {
            return self.attack(rules, message, reader, writer, &request, &host, &rule);
        }
        let mut connection = mirror.connect(client, &host);
        connection.client(&mirror::request_head(&request, false).0);
        connection.server(&mirror::response_head(&response));
        if !message.body.present {
            if mirror.inline() {
                connection.close();
                match connection.verdict() {
                    Verdict::Pass => {}
                    Verdict::Silent if !required => {}
                    x => return self.stopped(rules, message, reader, writer, &request, &host, x, &connection.rule()),
                }
            }
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        match self.tee(message, reader, writer, &rules.version, "res", &response, &mut connection, false, required)? {
            Verdict::Pass => Ok(()),
            x => self.stopped(rules, message, reader, writer, &request, &host, x, &connection.rule()),
        }
    }

    /// Pass the message on and show it to Suricata; a blocking rule cuts it off.
    /// When the traffic waits for the verdict (mirror.rs), content is collected for a moment and
    /// goes on once it is permitted, so a normal page is stopped before anything of it arrives.
    /// Not Pass: stopped before anything was sent, the caller has to answer.
    #[allow(clippy::too_many_arguments)]
    fn tee(&self, message: &mut Message, reader: &mut impl Source, writer: &mut impl Write, istag: &str, kind: &str, head: &Head,
           connection: &mut mirror::Connection, chunked: bool, required: bool) -> io::Result<Verdict> {
        let judge = |connection: &mirror::Connection| match connection.verdict() {
            Verdict::Silent if !required => Verdict::Pass,
            x => x,
        };
        // the transfer stays incomplete, Squid closes the connection of the client
        let cut = || io::Error::other("stopped by a rule");
        let inline = connection.inline();
        let mut seen = 0;
        let mut started = false;
        let mut held: Vec<u8> = Vec::new();
        let mut since = Instant::now();
        while let Some(data) = message.body.read(reader, writer)? {
            let part = &data[..data.len().min(mirror::MAX_BODY - seen)];
            seen += part.len();
            if !part.is_empty() {
                if kind == "res" {
                    connection.server(part);
                } else if chunked {
                    connection.client(&[format!("{:x}\r\n", part.len()).as_bytes(), part, b"\r\n"].concat());
                } else {
                    connection.client(part);
                }
            }
            if inline {
                if held.is_empty() {
                    since = Instant::now();
                }
                held.extend_from_slice(&data);
                // something slow or endless must not hang
                if held.len() < HOLD && since.elapsed() < HOLD_TIME && reader.soon(HOLD_TIME - since.elapsed().min(HOLD_TIME)) {
                    continue;
                }
            }
            match judge(connection) {
                Verdict::Pass => {}
                _ if started => return Err(cut()),
                x => return Ok(x),
            }
            if !std::mem::replace(&mut started, true) {
                icap::write_head(writer, istag, kind, head, true)?;
            }
            icap::write_chunk(writer, if inline { &held } else { &data })?;
            held.clear();
            writer.flush()?;
        }
        if kind == "req" {
            if chunked {
                connection.client(b"0\r\n\r\n");
            }
            connection.server(EMPTY_ANSWER);
        }
        connection.close();
        if inline {
            match judge(connection) {
                Verdict::Pass => {}
                _ if started => return Err(cut()),
                x => return Ok(x),
            }
        }
        if !started {
            icap::write_head(writer, istag, kind, head, true)?;
        }
        if !held.is_empty() {
            icap::write_chunk(writer, &held)?;
        }
        icap::write_end(writer)?;
        Ok(Verdict::Pass)
    }

    /// Counts the use of a cloud service.  :return: the rule that blocks it, and whether it is an upload
    fn cloud(&self, client: IpAddr, request: &Head, host: &str, path: &str, body: bool) -> Option<(String, bool)> {
        let settings = self.cloud.read().unwrap().clone();
        if !settings.active() {
            return None;
        }
        let method = request_line(request)?.0;
        let visit = settings.visit(method, host, path, request, body)?;
        let decision = settings.decide(client, &visit, &self.who.read().unwrap());
        let blocked = decision.as_ref().is_some_and(|x| x.block);
        self.usage.lock().unwrap().add(now(), client, &visit, blocked);
        let decision = decision?;
        let mut noted = self.noted.lock().unwrap();
        let key = (client, visit.service.clone(), decision.rule.clone());
        if visit.upload || !noted.get(&key).is_some_and(|x| x.elapsed() < Duration::from_secs(600)) {
            if !visit.upload {
                if noted.len() > 10_000 {
                    noted.clear();
                }
                noted.insert(key, Instant::now());
            }
            if !settings.events.is_empty() {
                urls::append(&settings.events, &serde_json::json!({"time": now(), "src": client.to_canonical().to_string(), "host": host, "service": visit.service,
                    "rule": decision.rule, "upload": visit.upload, "size": visit.size, "blocked": decision.block}));
            }
        }
        decision.block.then_some((decision.rule, visit.upload))
    }

    /// Holds an upload back until it is known what is in it.
    fn data(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write) -> io::Result<()> {
        let dlp = self.dlp.read().unwrap().clone();
        let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
        let request = message.request.clone();
        let parts = request.as_ref().and_then(request_line).and_then(|(_, x)| split_url(x)).map(|x| (x.1, x.2.to_string()));
        let (Some(client), Some(request), Some((host, path))) = (client, request, parts) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        if let Some((rule, upload)) = self.cloud(client, &request, &host, &path, message.body.present) {
            let page = if is_navigation(&request) {
                urls::cloud_page(&host, &rule, upload, request.get("Accept-Language").unwrap_or(""))
            } else {
                String::new()
            };
            let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
            return self.answer(rules, message, reader, writer, "403 Forbidden", &fields, page.as_bytes());
        }
        if !message.body.present {
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        if !dlp.wanted(client, &host) {
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        self.uploads.fetch_add(1, Relaxed);
        // reserved in steps before they are used: small forms need little, large files grow a megabyte at a time
        let mut share = self.memory.share(client);
        let mut reserved = 0;
        let mut body: Vec<u8> = Vec::new();
        let mut whole = false;
        while body.len() < dlp.settings.limit {
            if body.len() + icap::PIECE > reserved {
                let step = if reserved == 0 { 4 * icap::PIECE } else { 1 << 20 };
                if !share.grow(step, PATIENCE) {
                    break;
                }
                reserved += step;
                body.reserve_exact(reserved - body.len());
            }
            let Some(data) = message.body.read(reader, writer)? else {
                whole = true;
                break;
            };
            body.extend_from_slice(&data);
        }
        // unpacking takes more memory than the upload itself, so only a few at the same time
        let mut turn = self.turns.share(client);
        let turned = turn.grow(1, PATIENCE * 6);
        // a mistake in the reading of files must not decide what happens
        let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| if turned { dlp.check(client, &host, &request, &path, &body) } else { Vec::new() }));
        drop(turn);
        let incomplete = !whole || !turned || found.is_err();
        let found = found.unwrap_or_default();
        for x in &found {
            self.leaks.fetch_add(1, Relaxed);
            if !dlp.settings.events.is_empty() {
                urls::append(&dlp.settings.events, &serde_json::json!({"time": now(), "src": client.to_canonical().to_string(), "host": host,
                    "rule": x.rule, "what": x.what, "file": x.file, "blocked": x.block || found[0].block}));
            }
        }
        if incomplete {
            self.unchecked.fetch_add(1, Relaxed);
        }
        let stop = found.first().filter(|x| x.block).map(|x| x.rule.clone());
        if stop.is_some() || incomplete && dlp.settings.required {
            self.leaks_blocked.fetch_add(1, Relaxed);
            let rule = stop.unwrap_or_else(|| "too large to be checked".into());
            let page = if is_navigation(&request) {
                urls::data_page(&host, &rule, request.get("Accept-Language").unwrap_or(""))
            } else {
                String::new()
            };
            let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
            return self.answer(rules, message, reader, writer, "403 Forbidden", &fields, page.as_bytes());
        }
        icap::write_head(writer, &rules.version, "req", &request, true)?;
        icap::write_chunk(writer, &body)?;
        drop(body);
        drop(share);
        while let Some(data) = message.body.read(reader, writer)? {
            icap::write_chunk(writer, &data)?;
        }
        icap::write_end(writer)
    }

    /// Copies programs, documents ... for the sandbox while they pass. The download itself never waits.
    fn files(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write) -> io::Result<()> {
        let settings = &rules.config.files;
        let client: Option<IpAddr> = message.icap.get("X-Client-IP").and_then(|x| x.trim().parse().ok());
        let request = message.request.clone();
        let target = request.as_ref().and_then(request_line).and_then(|(_, x)| split_url(x)).map(|x| (x.1, x.2.to_string()));
        let (Some(client), Some(request), Some(response), Some((host, path)), true) = (client, request, message.response.clone(), target, message.body.present) else {
            return icap::unchanged(message, reader, writer, &rules.version);
        };
        if !settings.wanted(&host, &request, &response) {
            return icap::unchanged(message, reader, writer, &rules.version);
        }
        // enough to see what it is
        let (mut start, mut whole) = (Vec::new(), false);
        while start.len() < 200 && !whole {
            match message.body.read(reader, writer)? {
                Some(x) => start.extend_from_slice(&x),
                None => whole = true,
            }
        }
        let name = files::name_of(&response, &path);
        let kind = files::kind_of(&start, &name).filter(|x| settings.kinds.iter().any(|k| k == x));
        let mut copy = kind.and_then(|_| files::Copy::new(settings, now()));
        let mut response = response;
        if kind.is_some_and(|x| settings.waits(x)) {
            // from the memory of the web proxy the next browser would get it without waiting
            response.set("Cache-Control", "no-store");
        }
        if kind.is_some_and(|x| settings.waits(x)) && (is_navigation(&request) || settings.wait_all) {
            return self.hold(rules, message, reader, writer, copy, start, client, &request, &response, &host, &name, kind.unwrap_or_default());
        }
        icap::write_head(writer, &rules.version, "res", &response, true)?;
        let mut data = Some(start);
        while let Some(x) = data {
            if let Some(copy) = copy.as_mut() {
                copy.write(&x);
            }
            icap::write_chunk(writer, &x)?;
            data = message.body.read(reader, writer)?;
        }
        icap::write_end(writer)?;
        if let Some(copy) = copy {
            copy.finish(&serde_json::json!({"time": now(), "src": client.to_canonical().to_string(), "host": host, "name": name, "kind": kind}));
        }
        Ok(())
    }

    /// Nothing of the file goes on before the result is there: it is kept, the browser gets a page that waits.
    #[allow(clippy::too_many_arguments)]
    fn hold(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, copy: Option<files::Copy>, start: Vec<u8>,
            client: IpAddr, request: &Head, response: &Head, host: &str, name: &str, kind: &str) -> io::Result<()> {
        let settings = &rules.config.files;
        let mut copy = copy;
        let mut data = Some(start);
        while let Some(x) = data {
            if !copy.as_mut().is_some_and(|c| c.add(&x)) {
                // too large to be examined: passes as always; no space left: as without a result
                if !settings.late && !copy.as_ref().is_some_and(|c| c.too_large(&x)) {
                    return self.waiting(rules, message, reader, writer, request, host, name, "", files::State::Late);
                }
                icap::write_head(writer, &rules.version, "res", response, true)?;
                if let Some(copy) = copy {
                    pour(copy.content()?, writer)?;
                }
                icap::write_chunk(writer, &x)?;
                while let Some(x) = message.body.read(reader, writer)? {
                    icap::write_chunk(writer, &x)?;
                }
                return icap::write_end(writer);
            }
            data = message.body.read(reader, writer)?;
        }
        let Some(copy) = copy else { return self.failed(rules, message, reader, writer, request, host) };
        let about = files::Held { time: now(), host: host.into(), name: name.into(), media: media_type(response) };
        let held = copy.hold(settings, &about);
        let state = held.as_ref().ok().map(|(digest, about)| settings.state(digest, about.time, now()));
        if state == Some(files::State::Passes) {
            icap::write_head(writer, &rules.version, "res", response, true)?;
            pour(copy.content()?, writer)?;
            icap::write_end(writer)?;
        }
        copy.finish(&serde_json::json!({"time": now(), "src": client.to_canonical().to_string(), "host": host, "name": name, "kind": kind}));
        match (state, held) {
            (Some(files::State::Passes), _) => Ok(()),
            (Some(state), Ok((digest, _))) => self.waiting(rules, message, reader, writer, request, host, name, &digest, state),
            _ => self.waiting(rules, message, reader, writer, request, host, name, "", files::State::Late),
        }
    }

    /// The page instead of a file. An error for everything that does not show it, or a page would be saved as setup.exe.
    #[allow(clippy::too_many_arguments)]
    fn waiting(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, request: &Head,
               host: &str, name: &str, digest: &str, state: files::State) -> io::Result<()> {
        let page = if is_navigation(request) {
            urls::waiting_page(host, name, &format!("/.bergfried-{}/held/{digest}", rules.config.token), state, request.get("Accept-Language").unwrap_or(""))
        } else {
            String::new()
        };
        let mut fields = vec![("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", state.name())];
        let status = if state == files::State::Waiting {
            fields.push(("Retry-After", "60"));
            "503 Service Unavailable"
        } else {
            "403 Forbidden"
        };
        self.answer(rules, message, reader, writer, status, &fields, page.as_bytes())
    }

    /// a file that was held back: "<sha256>?state" asks for the result, without it the file itself
    #[allow(clippy::too_many_arguments)]
    fn held(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, request: &Head, host: &str, path: &str) -> io::Result<()> {
        let settings = &rules.config.files;
        let (digest, question) = path.split_once('?').unwrap_or((path, ""));
        let found = settings.open(digest).filter(|x| x.0.host == host);
        let Some((about, file)) = found else {
            let fields = [("Content-Type", "application/json"), ("Cache-Control", "no-store")];
            return self.answer(rules, message, reader, writer, "404 Not Found", &fields, b"{\"state\": \"gone\"}");
        };
        let state = settings.state(digest, about.time, now());
        if question == "state" {
            let fields = [("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")];
            return self.answer(rules, message, reader, writer, "200 OK", &fields, format!("{{\"state\": \"{}\"}}", state.name()).as_bytes());
        }
        if state != files::State::Passes {
            return self.waiting(rules, message, reader, writer, request, host, &about.name, digest, state);
        }
        while message.body.read(reader, writer)?.is_some() {}
        let mut head = Head { start: "HTTP/1.1 200 OK".into(), fields: vec![] };
        let media = if about.media.contains('/') && !about.media.contains("html") && !about.media.contains("xml") { about.media.as_str() } else { "application/octet-stream" };
        head.set("Content-Type", media);
        head.set("Content-Disposition", &files::attachment(&about.name));
        head.set("Content-Length", &file.metadata()?.len().to_string());
        head.set("Cache-Control", "no-store");
        head.set("X-Content-Type-Options", "nosniff");
        icap::write_head(writer, &rules.version, "res", &head, true)?;
        pour(file, writer)?;
        icap::write_end(writer)
    }

    /// the page of a transfer that was stopped
    #[allow(clippy::too_many_arguments)]
    fn stopped(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write,
               request: &Head, host: &str, verdict: Verdict, rule: &str) -> io::Result<()> {
        if verdict == Verdict::Silent {
            return self.failed(rules, message, reader, writer, request, host);
        }
        self.attack(rules, message, reader, writer, request, host, rule)
    }

    /// nothing passes without the intrusion prevention, and it does not work
    fn failed(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write,
              request: &Head, host: &str) -> io::Result<()> {
        let page = if is_navigation(request) {
            urls::failed_page(host, request.get("Accept-Language").unwrap_or(""))
        } else {
            String::new()
        };
        let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("Retry-After", "30"),
                      ("X-Bergfried", "not inspected")];
        self.answer(rules, message, reader, writer, "503 Service Unavailable", &fields, page.as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    fn attack(&self, rules: &Rules, message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write,
              request: &Head, host: &str, rule: &str) -> io::Result<()> {
        let page = if is_navigation(request) {
            urls::attack_page(host, rule, request.get("Accept-Language").unwrap_or(""))
        } else {
            String::new()
        };
        let fields = [("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("X-Bergfried", "blocked")];
        self.answer(rules, message, reader, writer, "403 Forbidden", &fields, page.as_bytes())
    }

    fn count(&self, client: Option<IpAddr>, change: impl Fn(&mut Client)) {
        let Some(address) = client.map(|x| x.to_canonical()) else { return };
        let mut clients = self.clients.lock().unwrap();
        if clients.len() >= MAX_CLIENTS && !clients.contains_key(&address) {
            // the one that was away longest makes room
            if let Some(old) = clients.iter().min_by_key(|x| x.1.last).map(|x| *x.0) {
                clients.remove(&old);
            }
        }
        let entry = clients.entry(address).or_default();
        change(entry);
        entry.last = now();
    }

    fn write_stats(&self, started: u64) {
        let rules = self.current();
        if rules.config.stats.is_empty() {
            return;
        }
        let services = self.cloud.read().unwrap().clone();
        if !services.usage.is_empty() {
            if let Err(e) = self.usage.lock().unwrap().save(&services.usage) {
                eprintln!("use of cloud services: {e}");
            }
        }
        let mirror = self.mirror.read().unwrap().clone();
        let mut names: Vec<(String, u64)> = self.names.lock().unwrap().iter().map(|(k, v)| (k.clone(), *v)).collect();
        names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        names.truncate(20);
        let data = serde_json::json!({
            "started": started, "updated": now(), "hide_rules": rules.hides, "block_rules": rules.blocks,
            "answer_rules": rules.answers.count(),
            "pages": self.pages.load(Relaxed), "blocked": self.blocked.load(Relaxed),
            "youtube": self.videos.load(Relaxed), "url_rules": self.urls.read().unwrap().count(), "links": self.urls.read().unwrap().count_links(),
            "inspection": {"active": mirror.active(), "attached": mirror.attached(), "watching": mirror.watching(), "packets": mirror.sent.load(Relaxed),
                "lost": mirror.lost.load(Relaxed), "alerts": mirror.alerts.load(Relaxed), "blocked": mirror.blocked.load(Relaxed)},
            "dlp": {"rules": self.dlp.read().unwrap().count(), "uploads": self.uploads.load(Relaxed), "found": self.leaks.load(Relaxed),
                "blocked": self.leaks_blocked.load(Relaxed), "unchecked": self.unchecked.load(Relaxed),
                "held": self.memory.used()},
            "cloud": {"rules": services.count(), "active": services.active()},
            "clients": *self.clients.lock().unwrap(),
            "phishing": {"brands": rules.brands.count(), "found": self.found.load(Relaxed)},
            "url_blocked": self.denied.load(Relaxed), "top_blocked": names,
        });
        let tmp = format!("{}.tmp", rules.config.stats);
        if let Err(e) = std::fs::write(&tmp, data.to_string()).and_then(|_| std::fs::rename(&tmp, &rules.config.stats)) {
            eprintln!("statistics: {e}");
        }
    }
}

/// an answer of YouTube that has to be known completely
struct Task<'a> {
    url: &'a str,
    host: &'a str,
    page: bool,
    /// take the advertisements out
    video: bool,
    html: bool,
    language: &'a str,
    /// look at the channel for this client
    guard: Option<IpAddr>,
}

/// a page that is compared with those of well-known brands
struct Watch<'a> {
    client: IpAddr,
    host: &'a str,
    path: &'a str,
    /// the server alone is suspicious
    hold: bool,
    language: &'a str,
    script: String,
}

struct Changed {
    head: Head,
    original: Head,
    gzip: bool,
    decoder: codec::Decoder,
}

fn pour(mut source: impl io::Read, writer: &mut impl Write) -> io::Result<()> {
    let mut data = vec![0; 65536];
    loop {
        match source.read(&mut data)? {
            0 => return Ok(()),
            n => icap::write_chunk(writer, &data[..n])?,
        }
    }
}

fn original(message: &mut Message, reader: &mut impl BufRead, writer: &mut impl Write, istag: &str, head: &Head,
            raw: Vec<u8>) -> io::Result<()> {
    icap::copy(message, reader, writer, istag, "res", head, raw)
}

fn now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |x| x.as_secs())
}

fn load_config(filename: &str) -> Result<Config, String> {
    let text = std::fs::read_to_string(filename).map_err(|e| format!("{filename}: {e}"))?;
    let mut config: Config = serde_json::from_str(&text).map_err(|e| format!("{filename}: {e}"))?;
    if config.token.is_empty() || !config.token.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("{filename}: token missing"));
    }
    if config.listen.is_empty() {
        config.listen = "127.0.0.1:1345".into();
    }
    Ok(config)
}

/// modification times of settings and lists
fn stamp(filename: &str, config: &Config) -> Vec<Option<(SystemTime, u64)>> {
    std::iter::once(file_stamp(filename)).chain(config.lists.iter().map(|x| file_stamp(&x.path))).collect()
}

fn file_stamp(filename: &str) -> Option<(SystemTime, u64)> {
    std::fs::metadata(filename).ok().and_then(|m| Some((m.modified().ok()?, m.len())))
}

fn page_process(catalog: &str, host: &str) -> ! {
    let brands = phishing::Catalog::load(&phishing::Settings { mode: phishing::Mode::Report, catalog: catalog.into(), own: Vec::new() });
    let mut html = Vec::new();
    let _ = io::Read::read_to_end(&mut io::stdin().lock(), &mut html);
    match brands.judge(host, &html) {
        Some(x) => println!("{} {}", if x.secret { "fake" } else { "waits" }, x.text()),
        None => println!("nothing"),
    }
    std::process::exit(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("-pdf") => dlp::pdf_process(),
        // for measurements: -page <brands.json> <server>, the page comes from the standard input
        Some("-page") => page_process(args.get(2).map_or("", String::as_str), args.get(3).map_or("", String::as_str)),
        Some("-fingerprint") => dlp::fingerprint_process(args.get(2).map_or("", String::as_str)),
        _ => {}
    }
    let (test, filename) = match args.iter().map(String::as_str).collect::<Vec<_>>()[1..] {
        ["-c", x] => (false, x.to_string()),
        ["-t", "-c", x] => (true, x.to_string()),
        _ => {
            eprintln!("usage: bergfried-icapd [-t] -c <settings.json>   (-t: check settings and lists)");
            std::process::exit(64);
        }
    };
    let config = load_config(&filename).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(78);
    });
    let mut last = stamp(&filename, &config);
    let listen = config.listen.clone();
    let mut last_urls = file_stamp(&config.url_rules);
    let mut last_dlp = (file_stamp(&config.dlp), file_stamp(&config.dlp_users));
    let data = Dlp::load(&config.dlp, &config.dlp_users);
    let who = Who::load(&config.dlp_users);
    let services = cloud::Settings::load(&config.cloud);
    let mut last_cloud = file_stamp(&config.cloud);
    let urls = UrlRules::load(&config.url_rules);
    let inspect = config.mirror.clone();
    let rules = Rules::load(config);
    println!("{} hide rules, {} block rules, {} URL rules, {} answers", rules.hides, rules.blocks, urls.count(), rules.answers.count());
    if test {
        return;
    }
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("{listen}: {e}");
        std::process::exit(71);
    });
    let turns = std::thread::available_parallelism().map_or(2, |x| x.get()).clamp(2, 4);
    let service = Arc::new(Service {
        rules: RwLock::new(Arc::new(rules)),
        urls: RwLock::new(Arc::new(urls)),
        mirror: RwLock::new(Mirror::new(inspect)),
        dlp: RwLock::new(Arc::new(data)),
        usage: Mutex::new(cloud::Usage::load(&services.usage)),
        cloud: RwLock::new(Arc::new(services)),
        noted: Mutex::new(HashMap::new()),
        who: RwLock::new(who),
        fakes: phishing::Memory::default(),
        found: AtomicU64::new(0),
        memory: Budget::new(MAX_HELD, MAX_HELD_CLIENT),
        scans: Budget::new(MAX_HELD, MAX_HELD_CLIENT),
        turns: Budget::new(turns, turns.div_ceil(2)),
        uploads: AtomicU64::new(0),
        leaks: AtomicU64::new(0),
        leaks_blocked: AtomicU64::new(0),
        unchecked: AtomicU64::new(0),
        clients: Mutex::default(),
        journal: Journal::default(),
        denied: AtomicU64::new(0),
        connections: AtomicUsize::new(0),
        pages: AtomicU64::new(0),
        blocked: AtomicU64::new(0),
        videos: AtomicU64::new(0),
        names: Mutex::new(HashMap::new()),
    });
    {
        // changed settings and lists apply without a restart
        let service = service.clone();
        std::thread::spawn(move || {
            let started = now();
            service.write_stats(started);
            for round in 1u64.. {
                std::thread::sleep(Duration::from_secs(5));
                if let Ok(config) = load_config(&filename) {
                    let current = file_stamp(&config.url_rules);
                    if current != last_urls {
                        last_urls = current;
                        *service.urls.write().unwrap() = Arc::new(UrlRules::load(&config.url_rules));
                    }
                    let current = file_stamp(&config.cloud);
                    if current != last_cloud {
                        last_cloud = current;
                        *service.cloud.write().unwrap() = Arc::new(cloud::Settings::load(&config.cloud));
                    }
                    let current = (file_stamp(&config.dlp), file_stamp(&config.dlp_users));
                    if current != last_dlp {
                        last_dlp = current;
                        *service.dlp.write().unwrap() = Arc::new(Dlp::load(&config.dlp, &config.dlp_users));
                        *service.who.write().unwrap() = Who::load(&config.dlp_users);
                    }
                    let current = stamp(&filename, &config);
                    if current != last {
                        last = current;
                        if *service.mirror.read().unwrap().settings() != config.mirror {
                            // the old one has to let go of the device and the socket first
                            *service.mirror.write().unwrap() = Mirror::new(mirror::Settings::default());
                            std::thread::sleep(Duration::from_secs(6));
                            *service.mirror.write().unwrap() = Mirror::new(config.mirror.clone());
                        }
                        let rules = Rules::load(config);
                        println!("reloaded: {} hide rules, {} block rules", rules.hides, rules.blocks);
                        *service.rules.write().unwrap() = Arc::new(rules);
                    }
                }
                let mirror = service.mirror.read().unwrap().clone();
                mirror.test();
                drop(mirror);
                if round % 6 == 0 {
                    service.write_stats(started);
                }
            }
        });
    }
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        if service.connections.load(Relaxed) >= MAX_CONNECTIONS {
            continue; // closed, Squid goes on without the filter
        }
        service.connections.fetch_add(1, Relaxed);
        let owner = service.clone();
        let started = std::thread::Builder::new().stack_size(1024 * 1024).spawn(move || {
            struct Guard(Arc<Service>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.connections.fetch_sub(1, Relaxed);
                }
            }
            let guard = Guard(owner);
            let _ = guard.0.connection(stream);
        });
        if started.is_err() {
            service.connections.fetch_sub(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(split_url("https://A.example:8443/x?y"), Some(("https://A.example:8443", "a.example".into(), "/x?y")));
        assert_eq!(split_url("https://a.example"), Some(("https://a.example", "a.example".into(), "")));
        assert_eq!(split_url("http://[::1]:80/"), Some(("http://[::1]:80", "[::1]".into(), "/")));
        assert_eq!(split_url("https://a\"><script>/"), None);
        assert_eq!(split_url("ftp://a.example/"), None);
        assert_eq!(plain_url("https://A.example:8443/x?Y"), "https://a.example/x?Y");
    }

    #[test]
    fn encodings() {
        for (before, after, changed) in [("gzip, deflate, br, zstd", "gzip", true), ("gzip", "gzip", false), ("br", "identity", true)] {
            let mut head = Head { start: String::new(), fields: vec![("accept-encoding".into(), before.into())] };
            assert_eq!(only_gzip(&mut head), changed);
            assert_eq!(head.get("Accept-Encoding"), Some(after));
        }
    }

    #[test]
    fn gzip_accepted() {
        let head = |x: &str| Head { start: String::new(), fields: vec![("accept-encoding".into(), x.into())] };
        assert!(accepts_gzip(&head("br, gzip;q=0.5")) && !accepts_gzip(&head("br, gzip;q=0")) && !accepts_gzip(&head("br")));
    }
}
