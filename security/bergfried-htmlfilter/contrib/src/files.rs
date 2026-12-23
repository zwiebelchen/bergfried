//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Downloads for the sandbox: programs, office documents ... are copied to a
//! folder while they pass. scripts/bergfried/sandbox.py takes them from there.
//!
//! By default nothing waits for the result, and whatever goes wrong here does not
//! stop a download. With "wait" a browser gets a page instead of the file. It asks
//! for the result every few seconds and then fetches the file from the firewall:
//! /.bergfried-<token>/held/<sha256>, answered from <folder>/held. An examination
//! takes minutes, no connection could stay open for so long.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use sha2::{Digest, Sha256};

use crate::icap::Head;

/// so many wait in the folder at most
const MAX_WAITING: usize = 200;
const PROGRAMS: &[&str] = &["exe", "dll", "scr", "com", "cpl", "msi", "msix", "appx", "jar", "apk", "js", "jse", "vbs", "vbe", "ps1", "bat", "cmd", "hta", "wsf", "lnk", "reg", "sh", "deb", "rpm", "dmg", "pkg"];
const OFFICE: &[&str] = &["doc", "docx", "docm", "dot", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlam", "ppt", "pptx", "pptm", "ppam", "rtf", "one", "odt", "ods", "odp"];
const ARCHIVES: &[&str] = &["zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "tar", "iso", "img", "vhd", "vhdx", "cab", "ace"];

#[derive(Clone, Debug, Default, serde::Deserialize, Hash)]
#[serde(default)]
pub struct Settings {
    /// empty: switched off
    pub folder: String,
    pub kinds: Vec<String>,
    pub limit: u64,
    /// servers whose files are known: updates of the operating systems
    pub skip: Vec<String>,
    /// hold these kinds back until the result is there
    pub wait: Vec<String>,
    /// also for programs that are no browser: they get "503, try again later"
    pub wait_all: bool,
    /// seconds until nobody waits any longer
    pub patience: u64,
    /// what happens without a result then: true lets the file through
    pub late: bool,
    /// results, written by sandbox.py: {"<sha256>": "clean" | "malicious" | "none"}
    pub results: String,
}

/// what is known about a file
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Waiting,
    Passes,
    /// no result in time, and nothing passes without one
    Late,
    Malicious,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Waiting => "waiting",
            State::Passes => "clean",
            State::Late => "late",
            State::Malicious => "malicious",
        }
    }
}

/// description of a file that is held back
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Held {
    pub time: u64,
    pub host: String,
    pub name: String,
    pub media: String,
}

pub fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// name of a download, from its header or its address
pub fn name_of(response: &Head, path: &str) -> String {
    let header = response.get("Content-Disposition").unwrap_or("");
    let named = header.split(';').filter_map(|x| x.trim().split_once('=')).filter(|x| x.0.trim().eq_ignore_ascii_case("filename")).map(|x| x.1.trim().trim_matches('"')).next();
    let text = named.unwrap_or_else(|| path.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or(""));
    let text: String = text.chars().filter(|c| !c.is_control() && !matches!(c, '/' | '\\')).take(120).collect();
    if text.is_empty() { "download".into() } else { text }
}

/// "save as" with this name, also for names that are not English
pub fn attachment(name: &str) -> String {
    let plain: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || " ._-()+".contains(c) { c } else { '_' }).collect();
    let full: String = name.bytes().map(|c| if c.is_ascii_alphanumeric() || b"._-".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect();
    format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{full}")
}

/// program, office, archive or pdf: from the first bytes, which can not lie, then from the name
pub fn kind_of(start: &[u8], name: &str) -> Option<&'static str> {
    let extension = name.rsplit_once('.').map(|x| x.1.to_ascii_lowercase()).unwrap_or_default();
    let named = |list: &[&str]| list.contains(&extension.as_str());
    let begins = |x: &[u8]| start.starts_with(x);
    if begins(b"MZ") || begins(b"\x7fELF") || begins(b"\xca\xfe\xba\xbe") || begins(b"\xcf\xfa\xed\xfe") {
        return Some("program");
    }
    if begins(b"\xd0\xcf\x11\xe0") {
        return Some(if extension == "msi" { "program" } else { "office" });
    }
    if begins(b"PK\x03\x04") {
        // "[Content_Types].xml" and "mimetype" come first in office documents
        let text = &start[..start.len().min(200)];
        let has = |x: &[u8]| text.windows(x.len()).any(|w| w == x);
        return Some(if named(PROGRAMS) { "program" } else if named(OFFICE) || has(b"[Content_Types].xml") || has(b"mimetypeapplication/vnd.oasis") { "office" } else { "archive" });
    }
    if begins(b"{\\rtf") {
        return Some("office");
    }
    if begins(b"%PDF") {
        return Some("pdf");
    }
    if begins(b"Rar!") || begins(b"7z\xbc\xaf\x27\x1c") || begins(b"MSCF") {
        return Some("archive");
    }
    // a page that says "not found" is no program, whatever its address is called
    let page = start.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'<') && extension != "hta" && extension != "wsf";
    if page { None } else if named(PROGRAMS) { Some("program") } else if named(OFFICE) { Some("office") } else if named(ARCHIVES) { Some("archive") } else { None }
}

impl Settings {
    pub fn active(&self) -> bool {
        !self.folder.is_empty()
    }

    pub fn waits(&self, kind: &str) -> bool {
        self.wait.iter().any(|x| x == kind)
    }

    /// result for a file that is held back since "since"
    pub fn state(&self, digest: &str, since: u64, now: u64) -> State {
        let results: std::collections::HashMap<String, String> =
            std::fs::read_to_string(&self.results).ok().and_then(|x| serde_json::from_str(&x).ok()).unwrap_or_default();
        match results.get(digest).map(String::as_str) {
            Some("clean") => State::Passes,
            Some("malicious") => State::Malicious,
            None if now < since.saturating_add(self.patience) => State::Waiting,
            _ if self.late => State::Passes,
            _ => State::Late,
        }
    }

    fn held(&self, digest: &str) -> PathBuf {
        Path::new(&self.folder).join("held").join(digest)
    }

    /// description and content of a file that is held back
    pub fn open(&self, digest: &str) -> Option<(Held, File)> {
        if !self.active() || !is_digest(digest) {
            return None;
        }
        let about = std::fs::read_to_string(self.held(digest).with_extension("json")).ok()?;
        Some((serde_json::from_str(&about).ok()?, File::open(self.held(digest)).ok()?))
    }

    /// is this answer a download that could be of interest? The scripts of a page are none.
    pub fn wanted(&self, host: &str, request: &Head, response: &Head) -> bool {
        let part = request.get("Sec-Fetch-Dest").is_some_and(|x| matches!(x.trim(), "script" | "style" | "image" | "font" | "audio" | "video" | "track" | "worker" | "serviceworker" | "sharedworker" | "manifest"));
        self.active() && response.start.split(' ').nth(1) == Some("200") && !part
            && response.get("Content-Encoding").is_none_or(|x| x.trim().is_empty() || x.eq_ignore_ascii_case("identity"))
            && response.get("Content-Length").and_then(|x| x.trim().parse::<u64>().ok()).is_none_or(|x| x > 0 && x <= self.limit)
            && !self.skip.iter().any(|x| host == x || host.strip_suffix(x.as_str()).is_some_and(|h| h.ends_with('.')))
    }
}

/// a copy that is being written; it vanishes when it is not finished
pub struct Copy {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    limit: u64,
    digest: Sha256,
}

static NUMBER: AtomicU64 = AtomicU64::new(0);

impl Copy {
    pub fn new(settings: &Settings, time: u64) -> Option<Copy> {
        let folder = Path::new(&settings.folder);
        if std::fs::read_dir(folder).ok()?.count() >= 2 * MAX_WAITING {
            return None;
        }
        let path = folder.join(format!("{time}-{}-{}.part", std::process::id(), NUMBER.fetch_add(1, Relaxed)));
        let file = File::create(&path).ok()?;
        Some(Copy { path, file: Some(file), size: 0, limit: settings.limit, digest: Sha256::new() })
    }

    pub fn write(&mut self, data: &[u8]) {
        if !self.add(data) {
            self.file = None;
        }
    }

    /// false: too large or no space left, what was added before is still there
    pub fn add(&mut self, data: &[u8]) -> bool {
        if self.size + data.len() as u64 > self.limit || !self.file.as_mut().is_some_and(|x| x.write_all(data).is_ok()) {
            return false;
        }
        self.size += data.len() as u64;
        self.digest.update(data);
        true
    }

    pub fn too_large(&self, data: &[u8]) -> bool {
        self.size + data.len() as u64 > self.limit
    }

    /// what was added so far
    pub fn content(&self) -> std::io::Result<std::io::Take<File>> {
        Ok(File::open(&self.path)?.take(self.size))
    }

    /// keep it for the browser that waits; the time of the first one counts
    pub fn hold(&self, settings: &Settings, about: &Held) -> std::io::Result<(String, Held)> {
        let digest: String = self.digest.clone().finalize().iter().map(|x| format!("{x:02x}")).collect();
        if let Some((old, _)) = settings.open(&digest) {
            if old.host == about.host {
                return Ok((digest, old));
            }
        }
        let path = settings.held(&digest);
        std::fs::create_dir_all(path.parent().unwrap())?;
        if !path.exists() {
            // the same file under another name, it needs no space of its own
            std::fs::hard_link(&self.path, &path)?;
        }
        let tmp = path.with_extension(format!("{}.tmp", NUMBER.fetch_add(1, Relaxed)));
        std::fs::write(&tmp, serde_json::to_string(about).unwrap_or_default())?;
        std::fs::rename(&tmp, path.with_extension("json"))?;
        Ok((digest, about.clone()))
    }

    pub fn finish(mut self, about: &serde_json::Value) {
        if self.file.take().is_none() || self.size == 0 {
            return;
        }
        // the description first: who sees the file finds it, too
        if std::fs::write(self.path.with_extension("json"), about.to_string()).is_ok() {
            let _ = std::fs::rename(&self.path, self.path.with_extension("file"));
        }
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        // after finish() it has another name
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        for (start, name, expected) in [(&b"MZ\x90"[..], "photo.jpg", Some("program")), (b"PK\x03\x04....", "a.zip", Some("archive")), (b"PK\x03\x04", "a.jar", Some("program")),
                (b"PK\x03\x04..............[Content_Types].xml", "x", Some("office")), (b"\xd0\xcf\x11\xe0", "a.doc", Some("office")), (b"\xd0\xcf\x11\xe0", "setup.msi", Some("program")),
                (b"%PDF-1.7", "a", Some("pdf")), (b"WScript.Shell", "invoice.js", Some("program")), (b" <!DOCTYPE html>", "setup.exe", None), (b"\xff\xd8\xff", "a.jpg", None),
                (b"hello", "readme.txt", None), (b"{\\rtf1", "a.doc", Some("office")), (b"<html><script>", "x.hta", Some("program"))] {
            assert_eq!(kind_of(start, name), expected, "{name}");
        }
    }

    #[test]
    fn names() {
        let mut head = Head::default();
        assert_eq!(name_of(&head, "/a/b/setup.exe?x=1/2"), "setup.exe");
        assert_eq!(name_of(&head, "/"), "download");
        head.set("Content-Disposition", "attachment; filename=\"../../Rechnung 1.docm\"; filename*=UTF-8''x");
        assert_eq!(name_of(&head, "/get"), "....Rechnung 1.docm");
    }

    #[test]
    fn downloads() {
        let s = Settings { folder: "/x".into(), kinds: vec![], limit: 100, skip: vec!["update.example".into()], ..Default::default() };
        let (mut request, mut response) = (Head::default(), Head { start: "HTTP/1.1 200 OK".into(), fields: vec![] });
        assert!(s.wanted("a.example", &request, &response) && !s.wanted("dl.update.example", &request, &response) && s.wanted("notupdate.example", &request, &response));
        response.set("Content-Length", "101");
        assert!(!s.wanted("a.example", &request, &response));
        response.set("Content-Length", "100");
        request.set("Sec-Fetch-Dest", "script");
        assert!(!s.wanted("a.example", &request, &response) && !Settings::default().wanted("a.example", &Head::default(), &response));
    }

    #[test]
    fn copies() {
        let folder = std::env::temp_dir().join(format!("files-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let s = Settings { folder: folder.to_str().unwrap().into(), limit: 10, ..Default::default() };
        let names = || { let mut x: Vec<String> = std::fs::read_dir(&folder).unwrap().map(|x| x.unwrap().path().extension().unwrap().to_str().unwrap().into()).collect(); x.sort(); x };
        let mut copy = Copy::new(&s, 5).unwrap();
        copy.write(b"12345");
        assert_eq!(names(), ["part"]);
        drop(copy);
        assert!(names().is_empty());
        let mut copy = Copy::new(&s, 5).unwrap();
        copy.write(b"12345");
        copy.write(b"678901");
        copy.finish(&serde_json::json!({}));
        assert!(names().is_empty());
        let mut copy = Copy::new(&s, 5).unwrap();
        copy.write(b"12345");
        copy.finish(&serde_json::json!({"a": 1}));
        assert_eq!(names(), ["file", "json"]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn held_back() {
        let folder = std::env::temp_dir().join(format!("bergfried-held-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let results = folder.join("results.json");
        let mut settings = Settings { folder: folder.to_str().unwrap().into(), limit: 10, wait: vec!["program".into()], patience: 60, late: false, results: results.to_str().unwrap().into(), ..Default::default() };
        assert!(settings.waits("program") && !settings.waits("office"));
        let mut copy = Copy::new(&settings, 5).unwrap();
        assert!(copy.add(b"MZ") && copy.add(b"12345678") && !copy.add(b"9"));
        let mut text = String::new();
        copy.content().unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "MZ12345678");
        let about = Held { time: 100, host: "a.example".into(), name: "x.exe".into(), media: "a/b".into() };
        let (digest, _) = copy.hold(&settings, &about).unwrap();
        assert!(is_digest(&digest) && !is_digest("../../../etc/passwd") && settings.open("..").is_none());
        // somebody else fetches it later: he does not have to wait longer
        assert_eq!(copy.hold(&settings, &Held { time: 150, ..about.clone() }).unwrap().1.time, 100);
        drop(copy);
        let (held, mut file) = settings.open(&digest).unwrap();
        text.clear();
        file.read_to_string(&mut text).unwrap();
        assert_eq!((text.as_str(), held.name.as_str()), ("MZ12345678", "x.exe"));
        assert_eq!(settings.state(&digest, 100, 120), State::Waiting);
        assert_eq!(settings.state(&digest, 100, 161), State::Late);
        for (text, state) in [("clean", State::Passes), ("malicious", State::Malicious), ("none", State::Late)] {
            std::fs::write(&results, format!("{{\"{digest}\": \"{text}\"}}")).unwrap();
            assert_eq!(settings.state(&digest, 100, 101), state);
        }
        settings.late = true;
        assert_eq!(settings.state(&digest, 100, 101), State::Passes);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
