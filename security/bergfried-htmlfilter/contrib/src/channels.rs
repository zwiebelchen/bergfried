// Copyright (c) 2026 The Bergfried Project, BSD-2-Clause (see LICENSE)
//! YouTube by channel: only these channels, or all but these.
//!
//! The description of a video in the page (ytInitialPlayerResponse) and in the
//! answers to the player names its channel. Without this description the player
//! has no addresses of the video, so there is nothing to look for later on.
use regex::bytes::Regex;
use std::sync::OnceLock;

#[derive(Default)]
pub struct Channels {
    /// "allow": only the listed ones, "block": all but them
    pub allow: bool,
    pub active: bool,
    names: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum Video {
    /// not about a video, or a permitted one
    Pass,
    /// name of the channel, as far as it is known
    Stop(String),
}

/// UC..., @name or an address with one of them, None for everything else
fn name(text: &str) -> Option<String> {
    let text = text.trim();
    let part = match text.split_once("youtube.com/") {
        Some((_, x)) => x.strip_prefix("channel/").unwrap_or(x).split(['/', '?', '#']).next().unwrap_or(""),
        None => text,
    };
    if part.len() == 24 && part.starts_with("UC") && part.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'_') {
        // upper and lower case are different channels
        return Some(part.to_string());
    }
    (part.len() > 1 && part.starts_with('@')).then(|| part.to_lowercase())
}

struct Patterns {
    details: Regex,
    channel: Regex,
    author: Regex,
    owner: Regex,
    stream: Regex,
}

fn patterns() -> &'static Patterns {
    static ALL: OnceLock<Patterns> = OnceLock::new();
    ALL.get_or_init(|| Patterns {
        // a quotation mark inside of a text is written as \", so a title can not pretend to be a key
        details: Regex::new(r#""videoDetails"\s*:\s*\{"#).unwrap(),
        channel: Regex::new(r#""channelId"\s*:\s*"(UC[\w-]{22})""#).unwrap(),
        author: Regex::new(r#""author"\s*:\s*"((?:[^"\\]|\\.){1,200})""#).unwrap(),
        owner: Regex::new(r#""ownerProfileUrl"\s*:\s*"https?:\\?/\\?/www\.youtube\.com\\?/(@[^"\\/]{1,100})""#).unwrap(),
        stream: Regex::new(r#""(?:streamingData|serverAbrStreamingUrl|hlsManifestUrl)"\s*:"#).unwrap(),
    })
}

impl Channels {
    pub fn new(mode: &str, list: &[String]) -> Channels {
        Channels { allow: mode == "allow", active: mode == "allow" || mode == "block", names: list.iter().filter_map(|x| name(x)).collect() }
    }

    fn listed(&self, id: &str, owner: &str) -> bool {
        self.names.iter().any(|x| x == id || !owner.is_empty() && *x == owner)
    }

    pub fn judge(&self, text: &[u8]) -> Video {
        if !self.active {
            return Video::Pass;
        }
        let p = patterns();
        let mut found = false;
        for place in p.details.find_iter(text) {
            // the description of a video is long, the channel comes before it
            let part = &text[place.end()..text.len().min(place.end() + 60_000)];
            let first = |x: &Regex, part: &[u8]| x.captures(part).map(|c| String::from_utf8_lossy(&c[1]).into_owned()).unwrap_or_default();
            let id = first(&p.channel, part);
            if id.is_empty() {
                continue;
            }
            found = true;
            let owner = first(&p.owner, &text[place.end()..]).to_lowercase();
            if self.listed(&id, &owner) != self.allow {
                let author = first(&p.author, part);
                return Video::Stop(if author.is_empty() { id } else { format!("{author} ({id})") });
            }
        }
        if self.allow && !found && p.stream.is_match(text) {
            // a video whose channel is not known is not one of the permitted ones
            return Video::Stop("?".into());
        }
        Video::Pass
    }
}

pub fn german(language: &str) -> bool {
    language.trim_start().to_ascii_lowercase().starts_with("de")
}

/// what the player shows instead of the video
pub fn player_answer(language: &str) -> String {
    let (reason, more) = if german(language) {
        ("Kanal gesperrt", "Dieser YouTube-Kanal ist in diesem Netz nicht erlaubt.")
    } else {
        ("Channel blocked", "This YouTube channel is not allowed in this network.")
    };
    serde_json::json!({"responseContext": {}, "playabilityStatus": {"status": "ERROR", "reason": reason, "errorScreen": {"playerErrorMessageRenderer": {
        "reason": {"simpleText": reason}, "subreason": {"simpleText": more}}}}}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "UCaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "UCbbbbbbbbbbbbbbbbbbbbbb";

    fn video(id: &str, handle: &str) -> Vec<u8> {
        format!(r#"{{"streamingData":{{}},"videoDetails":{{"videoId":"x","title":"fake \"channelId\":\"{A}\"","channelId":"{id}","author":"Some \"One\""}},"microformat":{{"playerMicroformatRenderer":{{"ownerProfileUrl":"http://www.youtube.com/{handle}"}}}}}}"#).into_bytes()
    }

    #[test]
    fn names() {
        assert_eq!(name(&format!(" https://www.youtube.com/channel/{A}/videos ")).as_deref(), Some(A));
        assert_eq!(name("https://youtube.com/@TheMaus?x=1").as_deref(), Some("@themaus"));
        assert_eq!(name("@DieMaus").as_deref(), Some("@diemaus"));
        for x in ["", "@", "Maus", "UCshort", "https://www.youtube.com/watch?v=1"] {
            assert_eq!(name(x), None, "{x}");
        }
    }

    #[test]
    fn channels() {
        let list = [A.to_string(), "@maus".to_string()];
        let (allow, block) = (Channels::new("allow", &list), Channels::new("block", &list));
        assert_eq!((allow.judge(&video(A, "@x")), allow.judge(&video(B, "@Maus"))), (Video::Pass, Video::Pass));
        assert_eq!(allow.judge(&video(B, "@other")), Video::Stop(format!("Some \\\"One\\\" ({B})")));
        assert!(matches!(block.judge(&video(A, "@x")), Video::Stop(_)) && matches!(block.judge(&video(B, "@MAUS")), Video::Stop(_)));
        assert_eq!(block.judge(&video(B, "@other")), Video::Pass);
        // a start page and searches have no video
        let other = format!(r#"{{"contents":[{{"channelId":"{B}"}}]}}"#).into_bytes();
        assert_eq!((allow.judge(&other), block.judge(&other)), (Video::Pass, Video::Pass));
        let unknown = br#"{"streamingData":{"formats":[]}}"#;
        assert!(matches!(allow.judge(unknown), Video::Stop(_)) && block.judge(unknown) == Video::Pass);
        assert_eq!(Channels::new("off", &list).judge(&video(B, "")), Video::Pass);
        assert!(matches!(Channels::new("allow", &[]).judge(&video(B, "")), Video::Stop(_)));
    }
}
