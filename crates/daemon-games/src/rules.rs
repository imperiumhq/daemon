fn split(rules: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = rules;
    while !rest.is_empty() {
        let pattern = rest
            .strip_prefix("regex:/")
            .or_else(|| rest.strip_prefix("not_regex:/"));
        let from = match pattern {
            Some(pattern) => {
                let start = rest.len() - pattern.len();
                let ends = pattern.match_indices('/').find(|(at, _)| {
                    let after =
                        pattern[at + 1..].trim_start_matches(|c: char| c.is_ascii_lowercase());
                    after.is_empty() || after.starts_with('|')
                });
                ends.map_or(0, |(at, _)| start + at)
            }
            None => 0,
        };
        let end = rest[from..].find('|').map_or(rest.len(), |at| from + at);
        out.push(rest[..end].trim());
        rest = rest.get(end + 1..).unwrap_or("");
    }
    out.retain(|r| !r.is_empty());
    out
}

pub fn validate(rules: &str, name: &str, value: Option<&str>) -> Result<(), String> {
    let rules = split(rules);
    let required = rules.contains(&"required");
    let value = value.unwrap_or("");
    if value.is_empty() {
        return if required {
            Err(format!("{name} is required"))
        } else {
            Ok(())
        };
    }
    let numeric = rules.iter().any(|r| matches!(*r, "integer" | "numeric"));
    for rule in &rules {
        let (rule, arg) = match rule.split_once(':') {
            Some((r, a)) => (r, Some(a)),
            None => (*rule, None),
        };
        match (rule, arg) {
            ("integer", _) => {
                value
                    .parse::<i64>()
                    .map_err(|_| format!("{name} must be a whole number"))?;
            }
            ("numeric", _) => {
                value
                    .parse::<f64>()
                    .map_err(|_| format!("{name} must be a number"))?;
            }
            ("boolean", _) => {
                if !matches!(value, "0" | "1" | "true" | "false") {
                    return Err(format!("{name} must be true or false"));
                }
            }
            ("alpha_num", _) => {
                if !value.chars().all(char::is_alphanumeric) {
                    return Err(format!("{name} may only hold letters and numbers"));
                }
            }
            ("alpha_dash", _) => {
                if !value
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
                {
                    return Err(format!(
                        "{name} may only hold letters, numbers, dashes and underscores"
                    ));
                }
            }
            ("url", _) => {
                if !(value.starts_with("http://") || value.starts_with("https://")) {
                    return Err(format!("{name} must be a URL"));
                }
            }
            ("in", Some(list)) => {
                if !list.split(',').any(|v| v == value) {
                    return Err(format!("{name} must be one of {list}"));
                }
            }
            ("not_in", Some(list)) => {
                if list.split(',').any(|v| v == value) {
                    return Err(format!("{name} can't be {value}"));
                }
            }
            ("max" | "min" | "size", Some(n)) => {
                let limit: f64 = n.parse().map_err(|_| format!("bad rule {rule}:{n}"))?;
                let measured = measure(value, numeric);
                let ok = match rule {
                    "max" => measured <= limit,
                    "min" => measured >= limit,
                    _ => measured == limit,
                };
                if !ok {
                    return Err(format!("{name} must be {rule} {n}"));
                }
            }
            ("between" | "digits_between", Some(range)) => {
                let bad = || format!("bad rule {rule}:{range}");
                let (lo, hi) = range.split_once(',').ok_or_else(bad)?;
                let lo: f64 = lo.trim().parse().map_err(|_| bad())?;
                let hi: f64 = hi.trim().parse().map_err(|_| bad())?;
                let measured = if rule == "digits_between" {
                    value.len() as f64
                } else {
                    measure(value, numeric)
                };
                if measured < lo || measured > hi {
                    return Err(format!("{name} must be between {lo} and {hi}"));
                }
            }
            ("regex", Some(pattern)) => {
                let regex =
                    php_regex(pattern).ok_or_else(|| format!("bad rule regex:{pattern}"))?;
                if !regex.is_match(value) {
                    return Err(format!("{name} is not in the right format"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn measure(value: &str, numeric: bool) -> f64 {
    if numeric {
        value.parse().unwrap_or(f64::NAN)
    } else {
        value.chars().count() as f64
    }
}

fn php_regex(pattern: &str) -> Option<regex::Regex> {
    let delimiter = pattern.chars().next()?;
    let end = pattern.rfind(delimiter)?;
    if end == 0 {
        return regex::Regex::new(pattern).ok();
    }
    let body = &pattern[delimiter.len_utf8()..end];
    let flags: String = pattern[end + delimiter.len_utf8()..]
        .chars()
        .filter(|c| matches!(c, 'i' | 'm' | 's' | 'x'))
        .collect();
    let full = if flags.is_empty() {
        body.to_string()
    } else {
        format!("(?{flags}){body}")
    };
    regex::Regex::new(&full).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_may_hold_the_character_that_splits_rules() {
        assert_eq!(
            split("required|regex:/^(a|b)$/i|max:5"),
            ["required", "regex:/^(a|b)$/i", "max:5"]
        );
        assert_eq!(split("nullable||string"), ["nullable", "string"]);
        assert_eq!(split("regex:/broken|max:5"), ["regex:/broken", "max:5"]);
        assert!(validate("required|regex:/^(a|b)$/", "X", Some("b")).is_ok());
        assert!(validate("required|regex:/^(a|b)$/", "X", Some("c")).is_err());
    }

    #[test]
    fn required_and_nullable() {
        assert!(validate("required|string", "A", None).is_err());
        assert!(validate("nullable|string|max:20", "A", None).is_ok());
        assert!(validate("required|string|max:3", "A", Some("abcd")).is_err());
    }

    #[test]
    fn numbers_and_ranges() {
        assert!(validate("required|integer|between:1,64", "P", Some("10")).is_ok());
        assert!(validate("required|integer|between:1,64", "P", Some("65")).is_err());
        assert!(validate("required|integer", "P", Some("ten")).is_err());
        assert!(validate("required|numeric|max:2", "P", Some("1.5")).is_ok());
    }

    #[test]
    fn lists_and_patterns() {
        assert!(validate("required|in:0,1", "B", Some("1")).is_ok());
        assert!(validate("required|in:0,1", "B", Some("2")).is_err());
        let jar = r"required|regex:/^([\w\d._-]+)(\.jar)$/";
        assert!(validate(jar, "J", Some("server.jar")).is_ok());
        assert!(validate(jar, "J", Some("server.zip")).is_err());
        assert!(validate("required|regex:/^[A-Z]+$/i", "J", Some("abc")).is_ok());
    }
}
