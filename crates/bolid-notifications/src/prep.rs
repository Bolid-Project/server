//! Per Resource Events (PREP) and Solid-PREP: notifications streamed in the
//! response to a GET that asks for them with `Accept-Events: "prep"`.
//!
//! The response body is `multipart/mixed` with two parts: the ordinary
//! representation, then a `multipart/digest` holding one notification per
//! part, as long as the response stays open. Solid-PREP requires
//! `application/ld+json` notifications; PREP's default `message/rfc822`
//! (headers only) is supported too.

use crate::{Activity, Event, timestamp};

/// Boundary of the outer `multipart/mixed` body.
pub const MAIN_BOUNDARY: &str = "prep-main-6f1c2b";
/// Boundary of the nested `multipart/digest` part.
pub const DIGEST_BOUNDARY: &str = "prep-digest-9a4e7d";

/// The `Accept-Events` value a server sends to advertise PREP.
pub const ADVERTISEMENT: &str = "\"prep\"; accept=(\"application/ld+json\" \"message/rfc822\")";

/// How notifications are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    JsonLd,
    Rfc822,
}

impl Format {
    pub fn media_type(self) -> &'static str {
        match self {
            Format::JsonLd => "application/ld+json",
            Format::Rfc822 => "message/rfc822",
        }
    }
}

/// What an `Accept-Events` header asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Negotiation {
    /// No PREP request: answer normally.
    NotRequested,
    /// PREP in a format we send.
    Prep(Format),
    /// PREP, but only in formats we don't send.
    Unsupported,
}

/// Reads `Accept-Events` (a structured-field list of protocols with
/// parameters). Unknown parameters are ignored. Without an `accept`
/// parameter PREP's default, `message/rfc822`, applies.
pub fn negotiate(accept_events: Option<&str>) -> Negotiation {
    let Some(value) = accept_events else {
        return Negotiation::NotRequested;
    };
    for member in split_outside(value, ',') {
        let mut params = split_outside(member, ';').into_iter();
        let protocol = params.next().unwrap_or_default().trim().trim_matches('"');
        if protocol != "prep" {
            continue;
        }
        let mut accepted: Vec<String> = vec![Format::Rfc822.media_type().to_owned()];
        for param in params {
            let Some((name, value)) = param.split_once('=') else {
                continue;
            };
            if name.trim() != "accept" {
                continue;
            }
            accepted = value
                .trim()
                .trim_start_matches('(')
                .trim_end_matches(')')
                .split([' ', ','])
                .map(|m| m.trim().trim_matches('"').to_ascii_lowercase())
                .filter(|m| !m.is_empty())
                .collect();
        }
        let wants = |t: &str| {
            accepted.iter().any(|a| {
                a == t || a == "*/*" || (a.ends_with("/*") && t.starts_with(&a[..a.len() - 1]))
            })
        };
        return if wants(Format::JsonLd.media_type()) {
            Negotiation::Prep(Format::JsonLd)
        } else if wants(Format::Rfc822.media_type()) {
            Negotiation::Prep(Format::Rfc822)
        } else {
            Negotiation::Unsupported
        };
    }
    Negotiation::NotRequested
}

/// Splits on `sep` outside quotes and parentheses.
fn split_outside(value: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut quoted, mut start) = (0i32, false, 0);
    for (i, c) in value.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth -= 1,
            c if c == sep && !quoted && depth == 0 => {
                out.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&value[start..]);
    out
}

/// The `Events` response header for a PREP response.
pub fn events_header(status: u16, expires_secs: Option<u64>) -> String {
    match expires_secs {
        Some(s) => format!("protocol=\"prep\", status={status}, expires={s}"),
        None => format!("protocol=\"prep\", status={status}"),
    }
}

/// The response's `Content-Type`.
pub fn content_type() -> String {
    format!("multipart/mixed; boundary=\"{MAIN_BOUNDARY}\"")
}

/// The first part (the representation) and the opening of the digest.
pub fn head(content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut out = format!("--{MAIN_BOUNDARY}\r\n").into_bytes();
    if let Some(t) = content_type {
        out.extend(format!("Content-Type: {t}\r\n").bytes());
    }
    out.extend(b"\r\n");
    out.extend(body);
    out.extend(
        format!(
            "\r\n--{MAIN_BOUNDARY}\r\nContent-Type: multipart/digest; boundary=\"{DIGEST_BOUNDARY}\"\r\n\r\n"
        )
        .bytes(),
    );
    out
}

/// One notification part about `topic`.
pub fn part(format: Format, event: &Event, topic: &str) -> Vec<u8> {
    let mut out = format!("--{DIGEST_BOUNDARY}\r\n").into_bytes();
    match format {
        Format::JsonLd => {
            out.extend(b"Content-Type: application/ld+json\r\n\r\n");
            out.extend(event.to_json().to_string().bytes());
        }
        Format::Rfc822 => {
            // multipart/digest parts default to message/rfc822.
            out.extend(b"\r\n");
            out.extend(format!("Method: {}\r\n", event.method).bytes());
            out.extend(format!("Date: {}\r\n", httpdate(event)).bytes());
            out.extend(format!("Event-ID: {}\r\n", uuid::Uuid::new_v4()).bytes());
            if let Some(state) = &event.state {
                out.extend(format!("ETag: {state}\r\n").bytes());
            }
            if event.object != topic {
                out.extend(format!("Content-Location: {}\r\n", event.object).bytes());
            }
        }
    }
    out.extend(b"\r\n");
    out
}

/// Closes both multipart bodies.
pub fn tail() -> Vec<u8> {
    format!("--{DIGEST_BOUNDARY}--\r\n--{MAIN_BOUNDARY}--\r\n").into_bytes()
}

/// Whether the stream for `topic` ends after `event` (the resource is gone).
pub fn ends_stream(event: &Event, topic: &str) -> bool {
    event.activity == Activity::Delete && event.object == topic
}

fn httpdate(event: &Event) -> String {
    // RFC 9110 IMF-fixdate.
    let t = time::OffsetDateTime::from(event.published);
    let format = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    t.format(&format)
        .unwrap_or_else(|_| timestamp(event.published))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;

    #[test]
    fn negotiation() {
        assert_eq!(negotiate(None), Negotiation::NotRequested);
        assert_eq!(negotiate(Some("\"other\"")), Negotiation::NotRequested);
        assert_eq!(
            negotiate(Some("\"prep\"; accept=application/ld+json")),
            Negotiation::Prep(Format::JsonLd)
        );
        assert_eq!(
            negotiate(Some(
                "\"x\"; accept=\"a, b\", \"prep\";accept=(\"message/rfc822\" \"application/ld+json\");q=0.5"
            )),
            Negotiation::Prep(Format::JsonLd)
        );
        assert_eq!(
            negotiate(Some("\"prep\"")),
            Negotiation::Prep(Format::Rfc822)
        );
        assert_eq!(
            negotiate(Some("\"prep\"; accept=\"message/*\"")),
            Negotiation::Prep(Format::Rfc822)
        );
        assert_eq!(
            negotiate(Some("\"prep\"; accept=\"text/plain\"")),
            Negotiation::Unsupported
        );
    }

    fn event(activity: Activity, object: &str) -> Event {
        Event {
            activity,
            object: object.into(),
            target: None,
            state: Some("\"e1\"".into()),
            method: "PUT".into(),
            published: SystemTime::UNIX_EPOCH + Duration::from_secs(86_400 * 365),
        }
    }

    #[test]
    fn framing() {
        let head = String::from_utf8(head(Some("text/turtle"), b"<a> <b> <c> .")).unwrap();
        assert!(head.starts_with(&format!(
            "--{MAIN_BOUNDARY}\r\nContent-Type: text/turtle\r\n\r\n<a>"
        )));
        assert!(head.ends_with("multipart/digest; boundary=\"prep-digest-9a4e7d\"\r\n\r\n"));
        let e = event(Activity::Update, "https://pod.example/a");
        let json = String::from_utf8(part(Format::JsonLd, &e, "https://pod.example/a")).unwrap();
        assert!(json.contains("Content-Type: application/ld+json\r\n\r\n{"));
        let mail = String::from_utf8(part(Format::Rfc822, &e, "https://pod.example/")).unwrap();
        assert!(
            mail.contains("Method: PUT\r\nDate: Fri, 01 Jan 1971 00:00:00 GMT\r\n"),
            "{mail}"
        );
        assert!(mail.contains("ETag: \"e1\""));
        assert!(mail.contains("Content-Location: https://pod.example/a"));
        assert!(String::from_utf8(tail()).unwrap().ends_with("--\r\n"));
        assert_eq!(
            events_header(200, Some(60)),
            "protocol=\"prep\", status=200, expires=60"
        );
        assert_eq!(events_header(406, None), "protocol=\"prep\", status=406");
        assert!(content_type().contains(MAIN_BOUNDARY));
        assert!(ends_stream(&event(Activity::Delete, "x"), "x"));
        assert!(!ends_stream(&event(Activity::Update, "x"), "x"));
    }
}
