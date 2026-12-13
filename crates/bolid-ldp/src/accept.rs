//! Proactive content negotiation on `Accept` (RFC 9110 §12.5.1).

/// Picks the offered media type the client prefers, as an index into
/// `offered`, or `None` if the client accepts none of them.
///
/// Each offered type takes the quality of the most specific matching range
/// (`type/subtype` over `type/*` over `*/*`). Ties go to the earlier offer,
/// so callers list the representation they would rather send first. Media
/// type parameters other than `q` are ignored. A missing or empty `Accept`
/// accepts anything.
pub fn choose(accept: Option<&str>, offered: &[&str]) -> Option<usize> {
    let accept = accept.map(str::trim).filter(|a| !a.is_empty());
    let Some(accept) = accept else {
        return (!offered.is_empty()).then_some(0);
    };
    let ranges: Vec<Range<'_>> = accept.split(',').filter_map(Range::parse).collect();
    let mut best: Option<(usize, u16)> = None;
    for (i, media_type) in offered.iter().enumerate() {
        let Some((kind, sub)) = media_type.split_once('/') else {
            continue;
        };
        let q = ranges
            .iter()
            .filter_map(|r| r.specificity(kind, sub).map(|s| (s, r.q)))
            .max_by_key(|(s, _)| *s)
            .map_or(0, |(_, q)| q);
        if q > 0 && best.is_none_or(|(_, b)| q > b) {
            best = Some((i, q));
        }
    }
    best.map(|(i, _)| i)
}

struct Range<'a> {
    kind: &'a str,
    sub: &'a str,
    /// Quality in thousandths.
    q: u16,
}

impl<'a> Range<'a> {
    fn parse(item: &'a str) -> Option<Self> {
        let mut parts = item.split(';');
        let (kind, sub) = parts.next()?.trim().split_once('/')?;
        let mut q = 1000;
        for param in parts {
            if let Some((name, value)) = param.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") {
                    q = parse_q(value.trim())?;
                }
            }
        }
        Some(Self {
            kind: kind.trim(),
            sub: sub.trim(),
            q,
        })
    }

    fn specificity(&self, kind: &str, sub: &str) -> Option<u8> {
        if self.kind == "*" && self.sub == "*" {
            Some(0)
        } else if !self.kind.eq_ignore_ascii_case(kind) {
            None
        } else if self.sub == "*" {
            Some(1)
        } else {
            self.sub.eq_ignore_ascii_case(sub).then_some(2)
        }
    }
}

/// `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`
fn parse_q(value: &str) -> Option<u16> {
    let (int, frac) = value.split_once('.').unwrap_or((value, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let thousandths: u16 = format!("{frac:0<3}").parse().ok()?;
    match int {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFERED: [&str; 3] = [
        "text/turtle",
        "application/ld+json",
        "application/n-triples",
    ];

    #[test]
    fn missing_accept_takes_the_first_offer() {
        assert_eq!(choose(None, &OFFERED), Some(0));
        assert_eq!(choose(Some("  "), &OFFERED), Some(0));
        assert_eq!(choose(None, &[]), None);
    }

    #[test]
    fn exact_match_wins() {
        assert_eq!(choose(Some("application/ld+json"), &OFFERED), Some(1));
        assert_eq!(
            choose(Some("application/LD+JSON; profile=\"x\""), &OFFERED),
            Some(1)
        );
    }

    #[test]
    fn quality_orders_offers() {
        let accept = "text/turtle;q=0.5, application/n-triples;q=0.9";
        assert_eq!(choose(Some(accept), &OFFERED), Some(2));
    }

    #[test]
    fn ties_go_to_the_earlier_offer() {
        assert_eq!(choose(Some("*/*"), &OFFERED), Some(0));
        assert_eq!(choose(Some("application/*"), &OFFERED), Some(1));
    }

    #[test]
    fn specific_ranges_override_wildcards() {
        let accept = "*/*;q=0.8, text/turtle;q=0";
        assert_eq!(choose(Some(accept), &OFFERED), Some(1));
    }

    #[test]
    fn nothing_acceptable() {
        assert_eq!(choose(Some("text/html"), &OFFERED), None);
        assert_eq!(choose(Some("text/turtle;q=0"), &OFFERED), None);
    }

    #[test]
    fn malformed_ranges_are_ignored() {
        assert_eq!(choose(Some("garbage, text/turtle;q=2"), &OFFERED), None);
        assert_eq!(
            choose(Some("text/turtle;q=0.1234, application/ld+json"), &OFFERED),
            Some(1)
        );
    }

    #[test]
    fn q_values() {
        assert_eq!(parse_q("1"), Some(1000));
        assert_eq!(parse_q("1.000"), Some(1000));
        assert_eq!(parse_q("0.5"), Some(500));
        assert_eq!(parse_q("0.05"), Some(50));
        assert_eq!(parse_q("1.5"), None);
        assert_eq!(parse_q("x"), None);
    }
}
