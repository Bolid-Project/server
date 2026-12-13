//! `xsd:duration` values for the `rate` feature, e.g. `PT10S` or `P1DT2H`.
//! Years and months have no fixed length, so they are refused.

use std::time::Duration;

/// Parses a day-time `xsd:duration`. Negative durations, years and months
/// are refused.
pub fn parse(value: &str) -> Option<Duration> {
    let rest = value.strip_prefix('P')?;
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) if !t.is_empty() => (d, Some(t)),
        Some(_) => return None,
        None => (rest, None),
    };
    if date.is_empty() && time.is_none() {
        return None;
    }
    let mut seconds = 0f64;
    let mut take = |part: &str, units: &[(char, f64)]| -> Option<()> {
        let mut number = String::new();
        let mut allowed = units.iter();
        for c in part.chars() {
            if c.is_ascii_digit() || c == '.' {
                number.push(c);
                continue;
            }
            // Units must come in order, each at most once.
            let (_, factor) = allowed.by_ref().find(|(u, _)| *u == c)?;
            if number.is_empty() {
                return None;
            }
            seconds += number.parse::<f64>().ok()? * factor;
            number.clear();
        }
        number.is_empty().then_some(())
    };
    take(date, &[('D', 86_400.0)])?;
    if let Some(time) = time {
        take(time, &[('H', 3_600.0), ('M', 60.0), ('S', 1.0)])?;
    }
    Duration::try_from_secs_f64(seconds).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_time_durations() {
        assert_eq!(parse("PT10S"), Some(Duration::from_secs(10)));
        assert_eq!(parse("PT1M"), Some(Duration::from_secs(60)));
        assert_eq!(
            parse("P1DT2H3M4.5S"),
            Some(Duration::from_secs_f64(93_784.5))
        );
        assert_eq!(parse("P2D"), Some(Duration::from_secs(172_800)));
    }

    #[test]
    fn invalid_durations() {
        for bad in [
            "", "P", "PT", "10S", "P1Y", "P1M", "PT1S1M", "PTS", "-PT1S", "PT1X", "PT1",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
