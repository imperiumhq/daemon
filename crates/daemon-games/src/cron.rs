use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minute: Vec<bool>,
    hour: Vec<bool>,
    day: Vec<bool>,
    month: Vec<bool>,
    weekday: Vec<bool>,
    day_any: bool,
    weekday_any: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct When {
    pub minute: u32,
    pub hour: u32,
    pub day: u32,
    pub month: u32,
    pub weekday: u32,
}

impl When {
    pub fn from(t: time::OffsetDateTime) -> Self {
        When {
            minute: t.minute() as u32,
            hour: t.hour() as u32,
            day: t.day() as u32,
            month: u8::from(t.month()) as u32,
            weekday: t.weekday().number_days_from_sunday() as u32,
        }
    }
}

fn field(text: &str, min: u32, max: u32, names: &[&str]) -> Result<Vec<bool>> {
    let bad = || Error::Invalid(format!("bad cron field {text:?}"));
    let value = |s: &str| -> Result<u32> {
        if let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(s)) {
            return Ok(i as u32 + min);
        }
        s.parse::<u32>().map_err(|_| bad())
    };
    let mut set = vec![false; (max + 1) as usize];
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().map_err(|_| bad())?),
            None => (part, 1),
        };
        if step == 0 {
            return Err(bad());
        }
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (value(a)?, value(b)?)
        } else {
            let v = value(range)?;
            (v, if part.contains('/') { max } else { v })
        };
        let hi = if max == 7 && hi == 7 { 7 } else { hi };
        if lo < min || hi > max || lo > hi {
            return Err(bad());
        }
        let mut v = lo;
        while v <= hi {
            set[v as usize] = true;
            v += step;
        }
    }
    Ok(set)
}

impl Cron {
    pub fn parse(text: &str) -> Result<Cron> {
        let text = match text.trim() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            other => other,
        };
        let parts: Vec<&str> = text.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(Error::Invalid(format!(
                "cron needs 5 fields (minute hour day month weekday), got {text:?}"
            )));
        }
        const MONTHS: &[&str] = &[
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        const DAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let mut weekday = field(parts[4], 0, 7, DAYS)?;
        if weekday[7] {
            weekday[0] = true;
        }
        weekday.truncate(7);
        Ok(Cron {
            minute: field(parts[0], 0, 59, &[])?,
            hour: field(parts[1], 0, 23, &[])?,
            day: field(parts[2], 1, 31, &[])?,
            month: field(parts[3], 1, 12, MONTHS)?,
            weekday,
            day_any: parts[2] == "*",
            weekday_any: parts[4] == "*",
        })
    }

    pub fn matches(&self, w: When) -> bool {
        let day = self.day[w.day as usize];
        let weekday = self.weekday[w.weekday as usize];
        let day_ok = match (self.day_any, self.weekday_any) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        };
        self.minute[w.minute as usize]
            && self.hour[w.hour as usize]
            && self.month[w.month as usize]
            && day_ok
    }

    pub fn next_after(&self, from: time::OffsetDateTime) -> Option<time::OffsetDateTime> {
        let mut t =
            from.replace_second(0).ok()?.replace_nanosecond(0).ok()? + time::Duration::minutes(1);
        for _ in 0..(366 * 24 * 60) {
            if self.matches(When::from(t)) {
                return Some(t);
            }
            t += time::Duration::minutes(1);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn parses_the_usual_shapes() {
        let c = Cron::parse("*/15 3-5 * * mon-fri").unwrap();
        assert!(c.matches(When::from(datetime!(2026-12-21 03:30 UTC))));
        assert!(!c.matches(When::from(datetime!(2026-12-20 03:30 UTC))));
        assert!(!c.matches(When::from(datetime!(2026-12-21 03:31 UTC))));
        assert!(Cron::parse("0 0 * *").is_err());
        assert!(Cron::parse("61 * * * *").is_err());
        assert!(Cron::parse("*/0 * * * *").is_err());
        let sunday = Cron::parse("0 12 * * 7").unwrap();
        assert!(sunday.matches(When::from(datetime!(2026-12-20 12:00 UTC))));
    }

    #[test]
    fn day_and_weekday_either_match_when_both_are_set() {
        let c = Cron::parse("0 0 1 * fri").unwrap();
        assert!(c.matches(When::from(datetime!(2027-01-01 00:00 UTC))));
        assert!(c.matches(When::from(datetime!(2026-12-25 00:00 UTC))));
        assert!(!c.matches(When::from(datetime!(2026-12-24 00:00 UTC))));
    }

    #[test]
    fn finds_the_next_run() {
        let c = Cron::parse("@daily").unwrap();
        assert_eq!(
            c.next_after(datetime!(2026-12-19 23:59:30 UTC)),
            Some(datetime!(2026-12-20 00:00 UTC))
        );
        let c = Cron::parse("30 4 29 2 *").unwrap();
        assert_eq!(c.next_after(datetime!(2026-12-19 00:00 UTC)), None);
    }
}
