use std::time::Duration;

/// Parse a human-friendly duration string such as `30s`, `5m`, `2h`, `1d`, `500ms`, or plain seconds.
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("Duration cannot be empty.".into());
    }
    if let Some(ms_str) = trimmed.strip_suffix("ms") {
        let val: u64 = ms_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration '{raw}'"))?;
        return Ok(Duration::from_millis(val));
    }
    if let Some(s_str) = trimmed.strip_suffix('s') {
        let val: u64 = s_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(val));
    }
    if let Some(m_str) = trimmed.strip_suffix('m') {
        let val: u64 = m_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(val.saturating_mul(60)));
    }
    if let Some(h_str) = trimmed.strip_suffix('h') {
        let val: u64 = h_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(val.saturating_mul(3600)));
    }
    if let Some(d_str) = trimmed.strip_suffix('d') {
        let val: u64 = d_str
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(val.saturating_mul(86400)));
    }
    let secs: u64 = trimmed
        .parse()
        .map_err(|_| format!("Invalid duration '{raw}'. Examples: 30s, 5m, 2h."))?;
    Ok(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_duration_units() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86400));
        assert_eq!(parse_duration("45").unwrap(), Duration::from_secs(45));
        assert!(parse_duration("abc").is_err());
    }
}
