//! Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//!
//! Where to insert the style sheet link into a page.

#[derive(Debug, PartialEq)]
pub enum Place {
    /// undecided, more data needed
    More,
    /// not a complete HTML document (fragment, JSON sent as text/html ...)
    No,
    At(usize),
}

/// give up when a page has not started its content after this many bytes
const LIMIT: usize = 256 * 1024;

fn starts(buf: &[u8], tag: &str) -> bool {
    buf.len() >= tag.len() && buf[..tag.len()].eq_ignore_ascii_case(tag.as_bytes())
}

/// tag name followed by a delimiter
fn is_tag(buf: &[u8], tag: &str) -> bool {
    starts(buf, tag) && matches!(buf.get(tag.len()), Some(b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'/' | b'>'))
}

fn find(buf: &[u8], needle: &str) -> Option<usize> {
    buf.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// position after the ">" that ends the tag, quotes respected
fn tag_end(buf: &[u8]) -> Option<usize> {
    let mut quote = None;
    for (i, &c) in buf.iter().enumerate() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None if c == b'>' => return Some(i + 1),
            None => {}
        }
    }
    None
}

/// Find the place for the link: in the head, after character set, title and
/// base (browsers look for the character set at the very beginning), before
/// everything else.
/// Only documents that start with a doctype, html or head are changed.
pub fn find_place(buf: &[u8], eof: bool) -> Place {
    // one packed piece may become much more than this, the place is at its beginning nevertheless
    let eof = eof || buf.len() > LIMIT;
    let buf = &buf[..buf.len().min(LIMIT)];
    let open = if eof { Place::No } else { Place::More };
    let mut pos = if buf.starts_with(b"\xef\xbb\xbf") { 3 } else { 0 };
    if buf.starts_with(b"\xfe\xff") || buf.starts_with(b"\xff\xfe") {
        return Place::No; // UTF-16
    }
    let mut document = false;
    loop {
        while matches!(buf.get(pos), Some(b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')) {
            pos += 1;
        }
        let rest = &buf[pos..];
        if rest.first().is_some_and(|c| *c != b'<') {
            return if document { Place::At(pos) } else { Place::No };
        }
        if rest.len() < 10 && !eof {
            return Place::More;
        }
        let end = if starts(rest, "<!--") {
            find(rest, "-->").map(|x| x + 3)
        } else if starts(rest, "<!doctype") {
            tag_end(rest).inspect(|_| document = true)
        } else if starts(rest, "<?xml") {
            find(rest, "?>").map(|x| x + 2)
        } else if is_tag(rest, "<html") || is_tag(rest, "<head") {
            tag_end(rest).inspect(|_| document = true)
        } else if !document {
            return Place::No;
        } else if is_tag(rest, "<meta") {
            match tag_end(rest) {
                Some(end) if find(&rest[..end], "content-security-policy").is_some() => return Place::At(pos),
                x => x,
            }
        } else if is_tag(rest, "<title") {
            find(rest, "</title>").map(|x| x + 8)
        } else if is_tag(rest, "<base") {
            tag_end(rest)
        } else {
            return Place::At(pos);
        };
        match end {
            Some(end) => pos += end,
            None => return open,
        }
    }
}

/// Allow the style sheet in a Content-Security-Policy header, everything else
/// stays as strict as the site wants it.
pub fn allow_style(header: &str, source: &str) -> String {
    header.split(',').map(|policy| allow(policy, source, ["style-src-elem", "style-src"])).collect::<Vec<_>>().join(",")
}

pub fn allow_script(header: &str, source: &str) -> String {
    header.split(',').map(|policy| allow(policy, source, ["script-src-elem", "script-src"])).collect::<Vec<_>>().join(",")
}

/// number the site uses once for its own scripts; needed next to 'strict-dynamic', which ignores addresses
pub fn nonce(header: &str) -> Option<&str> {
    let start = header.find("'nonce-")? + 7;
    let nonce = &header[start..start + header[start..].find('\'')?];
    (!nonce.is_empty() && nonce.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=-_".contains(&c))).then_some(nonce)
}

fn allow(policy: &str, source: &str, names: [&str; 2]) -> String {
    let mut directives: Vec<String> = policy.split(';').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    let name = |x: &str| x.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    let add = |x: &str| {
        let mut words: Vec<&str> = x.split_whitespace().skip(1).filter(|w| !w.eq_ignore_ascii_case("'none'")).collect();
        words.push(source);
        words.join(" ")
    };
    for wanted in [names[0], names[1], "default-src"] {
        // the first directive of a name counts
        if let Some(i) = directives.iter().position(|x| name(x) == wanted) {
            let sources = add(&directives[i]);
            if wanted == "default-src" {
                directives.push(format!("{} {sources}", names[0]));
            } else {
                directives[i] = format!("{wanted} {sources}");
            }
            return directives.join("; ");
        }
    }
    policy.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(page: &str) -> String {
        match find_place(page.as_bytes(), true) {
            Place::At(pos) => format!("{}|{}", &page[..pos], &page[pos..]),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn places() {
        assert_eq!(at("<!DOCTYPE html><html lang='a>b'><head><meta charset=utf-8><title>x<y</title><script>1</script>"),
                   "<!DOCTYPE html><html lang='a>b'><head><meta charset=utf-8><title>x<y</title>|<script>1</script>");
        assert_eq!(at("<!-- hi --><html><body>x"), "<!-- hi --><html>|<body>x");
        assert_eq!(at("<!doctype html>\n<p>hello"), "<!doctype html>\n|<p>hello");
        assert_eq!(at("<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"style-src 'none'\"><link>"),
                   "<html><head>|<meta http-equiv=\"Content-Security-Policy\" content=\"style-src 'none'\"><link>");
        assert_eq!(at("<html><head></head><body>"), "<html><head>|</head><body>");
        // header is not head
        assert_eq!(at("<!doctype html><header>x</header>"), "<!doctype html>|<header>x</header>");
    }

    #[test]
    fn no_document() {
        for page in ["{\"a\": \"<html>\"}", "<div>fragment</div>", "", "   ", "\u{0}\u{1}", "<!doctype"] {
            assert_eq!(find_place(page.as_bytes(), true), Place::No, "{page}");
        }
        assert_eq!(find_place(&vec![b' '; LIMIT + 1], false), Place::No);
        assert_eq!(find_place(format!("<html><head><script>{}", " ".repeat(2 * LIMIT)).as_bytes(), false), Place::At(12));
    }

    #[test]
    fn every_split_gives_the_same_place() {
        let page = b"<!DOCTYPE html><!-- a --><html><head><meta charset='utf-8'><title>T</title><link rel=x></head>";
        let full = find_place(page, true);
        for i in 0..page.len() {
            let part = find_place(&page[..i], false);
            assert!(part == Place::More || part == full, "{i} {part:?}");
        }
    }

    #[test]
    fn csp_script() {
        let src = "https://a.example/.b/";
        assert_eq!(allow_script("script-src 'self'; style-src 'none'", src), "script-src 'self' https://a.example/.b/; style-src 'none'");
        assert_eq!(nonce("script-src 'strict-dynamic' 'nonce-aB1+/=' x"), Some("aB1+/="));
        assert!(nonce("script-src 'nonce-a\"b'").is_none() && nonce("script-src 'self'").is_none());
    }

    #[test]
    fn csp() {
        let src = "https://a.example/.b/";
        assert_eq!(allow_style("script-src 'self'", src), "script-src 'self'");
        assert_eq!(allow_style("default-src 'none'; img-src *", src),
                   "default-src 'none'; img-src *; style-src-elem https://a.example/.b/");
        assert_eq!(allow_style("style-src 'nonce-x'; default-src 'self'", src),
                   "style-src 'nonce-x' https://a.example/.b/; default-src 'self'");
        assert_eq!(allow_style("style-src 'none', default-src 'self'", src),
                   "style-src https://a.example/.b/,default-src 'self'; style-src-elem 'self' https://a.example/.b/");
    }
}
