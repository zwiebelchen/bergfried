//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Downloads for the sandbox: programs, office documents ... are copied to a
//! folder while they pass. Nothing waits for it, and whatever goes wrong here
//! does not stop a download. scripts/bergfried/sandbox.py takes them from there.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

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
}

/// name of a download, from its header or its address
pub fn name_of(response: &Head, path: &str) -> String {
    let header = response.get("Content-Disposition").unwrap_or("");
    let named = header.split(';').filter_map(|x| x.trim().split_once('=')).filter(|x| x.0.trim().eq_ignore_ascii_case("filename")).map(|x| x.1.trim().trim_matches('"')).next();
    let text = named.unwrap_or_else(|| path.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or(""));
    let text: String = text.chars().filter(|c| !c.is_control() && !matches!(c, '/' | '\\')).take(120).collect();
    if text.is_empty() { "download".into() } else { text }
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
        Some(Copy { path, file: Some(file), size: 0, limit: settings.limit })
    }

    pub fn write(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        if self.size > self.limit || self.file.as_mut().is_some_and(|x| x.write_all(data).is_err()) {
            self.file = None;
        }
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
        let s = Settings { folder: "/x".into(), kinds: vec![], limit: 100, skip: vec!["update.example".into()] };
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
}
