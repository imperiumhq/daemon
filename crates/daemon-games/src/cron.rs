use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};

use crate::{Error, Result};

const DAY: i64 = 24 * 60;
const LONGEST_SHIFT: i64 = 3 * 60;

#[derive(Debug, Clone, PartialEq)]
pub struct Zone(TimeZone);

impl Zone {
    pub fn utc() -> Self {
        Zone(TimeZone::UTC)
    }

    pub fn find(name: &str) -> Result<Self> {
        let name = name.trim();
        if name.is_empty() {
            return Ok(Zone::utc());
        }
        if let Some(offset) = fixed(name) {
            return Ok(Zone(TimeZone::fixed(offset)));
        }
        TimeZone::get(name)
            .map(Zone)
            .map_err(|_| Error::Invalid(format!("this node doesn't know the timezone {name}")))
    }

    fn shift(&self, minute: i64) -> i64 {
        Timestamp::from_second(minute.saturating_mul(60))
            .map(|at| i64::from(self.0.to_offset(at).seconds()).div_euclid(60))
            .unwrap_or(0)
    }
}

fn fixed(name: &str) -> Option<Offset> {
    let sign = match name.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = name[1..].chars().filter(|c| *c != ':').collect();
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (hours, minutes): (i32, i32) = (digits[..2].parse().ok()?, digits[2..].parse().ok()?);
    if hours > 14 || minutes > 59 {
        return None;
    }
    Offset::from_seconds(sign * (hours * 3600 + minutes * 60)).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minute: Vec<bool>,
    hour: Vec<bool>,
    day: Vec<bool>,
    month: Vec<bool>,
    weekday: Vec<bool>,
    day_any: bool,
    weekday_any: bool,
    every_hour: bool,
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
    pub fn at(wall: i64) -> Option<Self> {
        time::OffsetDateTime::from_unix_timestamp(wall.checked_mul(60)?)
            .ok()
            .map(When::from)
    }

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
        let hour = field(parts[1], 0, 23, &[])?;
        Ok(Cron {
            minute: field(parts[0], 0, 59, &[])?,
            every_hour: hour.iter().all(|on| *on),
            hour,
            day: field(parts[2], 1, 31, &[])?,
            month: field(parts[3], 1, 12, MONTHS)?,
            weekday,
            day_any: parts[2] == "*",
            weekday_any: parts[4] == "*",
        })
    }

    pub fn matches(&self, w: When) -> bool {
        self.on_day(w) && self.minute[w.minute as usize] && self.hour[w.hour as usize]
    }

    fn on_day(&self, w: When) -> bool {
        let day = self.day[w.day as usize];
        let weekday = self.weekday[w.weekday as usize];
        let day_ok = match (self.day_any, self.weekday_any) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        };
        self.month[w.month as usize] && day_ok
    }

    fn matches_wall(&self, wall: i64) -> bool {
        When::at(wall).is_some_and(|w| self.matches(w))
    }

    pub fn due(&self, zone: &Zone, minute: i64) -> bool {
        let shift = zone.shift(minute);
        let wall = minute + shift;
        if self.every_hour {
            return self.matches_wall(wall);
        }
        let jumped = shift - zone.shift(minute - 1);
        if jumped > 0 && (wall - jumped..wall).any(|skipped| self.matches_wall(skipped)) {
            return true;
        }
        self.matches_wall(wall) && !happened_before(zone, minute, shift)
    }

    pub fn next_after(&self, zone: &Zone, minute: i64) -> Option<i64> {
        let mut at = minute + 1;
        let end = minute + 366 * DAY;
        while at <= end {
            if self.due(zone, at) {
                return Some(at);
            }
            let wall = at + zone.shift(at);
            let today = When::at(wall).is_some_and(|w| self.on_day(w));
            let left = DAY - wall.rem_euclid(DAY);
            at += match today {
                true => 1,
                false => (left - LONGEST_SHIFT).max(1),
            };
        }
        None
    }
}

fn happened_before(zone: &Zone, minute: i64, shift: i64) -> bool {
    let earlier = zone.shift(minute - LONGEST_SHIFT);
    let back = earlier - shift;
    back > 0 && zone.shift(minute - back) == earlier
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

    fn minute(at: time::OffsetDateTime) -> i64 {
        at.unix_timestamp() / 60
    }

    fn runs(cron: &str, zone: &str, from: time::OffsetDateTime, hours: i64) -> Vec<String> {
        let (cron, zone) = (Cron::parse(cron).unwrap(), Zone::find(zone).unwrap());
        let from = minute(from);
        (from..from + hours * 60)
            .filter(|m| cron.due(&zone, *m))
            .map(|m| {
                let at = time::OffsetDateTime::from_unix_timestamp(m * 60).unwrap();
                format!("{:02} {:02}:{:02}", at.day(), at.hour(), at.minute())
            })
            .collect()
    }

    #[test]
    fn finds_the_next_run() {
        let next = |cron: &str, zone: &str, from| {
            Cron::parse(cron)
                .unwrap()
                .next_after(&Zone::find(zone).unwrap(), minute(from))
        };
        let from = datetime!(2026-12-19 23:59:30 UTC);
        assert_eq!(
            next("@daily", "UTC", from),
            Some(minute(datetime!(2026-12-20 00:00 UTC)))
        );
        assert_eq!(
            next("0 4 1 * *", "Asia/Kolkata", from),
            Some(minute(datetime!(2026-12-31 22:30 UTC)))
        );
        assert_eq!(
            next("30 2 28 3 *", "Europe/Berlin", from),
            Some(minute(datetime!(2027-03-28 01:00 UTC)))
        );
        assert_eq!(next("30 4 29 2 *", "UTC", from), None);
    }

    #[test]
    fn times_are_local_also_in_half_hour_zones() {
        let day = datetime!(2026-12-21 00:00 UTC);
        assert_eq!(runs("0 4 * * *", "", day, 24), ["21 04:00"]);
        assert_eq!(runs("0 4 * * *", "Asia/Kolkata", day, 24), ["21 22:30"]);
        assert_eq!(runs("0 4 * * *", "Asia/Kathmandu", day, 24), ["21 22:15"]);
        assert_eq!(runs("0 4 * * *", "America/St_Johns", day, 24), ["21 07:30"]);
        assert_eq!(runs("0 4 * * *", "+05:30", day, 24), ["21 22:30"]);
        assert_eq!(runs("0 1 * * tue", "Asia/Tokyo", day, 48), ["21 16:00"]);
    }

    #[test]
    fn a_time_the_clock_skips_runs_once_right_after() {
        let night = datetime!(2027-03-28 00:00 UTC);
        let berlin = "Europe/Berlin";
        assert_eq!(runs("30 2 * * *", berlin, night, 24), ["28 01:00"]);
        assert_eq!(runs("0 3 * * *", berlin, night, 24), ["28 01:00"]);
        assert_eq!(runs("0 2,3 * * *", berlin, night, 24), ["28 01:00"]);
        assert_eq!(
            runs("30 * * * *", berlin, night, 3),
            ["28 00:30", "28 01:30", "28 02:30"]
        );
        let howe = datetime!(2026-10-03 14:00 UTC);
        assert_eq!(
            runs("10 2 * * *", "Australia/Lord_Howe", howe, 24),
            ["03 15:30"]
        );
    }

    #[test]
    fn a_time_that_comes_twice_runs_once() {
        let night = datetime!(2026-10-24 23:00 UTC);
        let berlin = "Europe/Berlin";
        assert_eq!(runs("30 2 * * *", berlin, night, 24), ["25 00:30"]);
        assert_eq!(runs("0 3 * * *", berlin, night, 24), ["25 02:00"]);
        assert_eq!(
            runs("0 * * * *", berlin, night, 4),
            ["24 23:00", "25 00:00", "25 01:00", "25 02:00"]
        );
        let howe = datetime!(2027-04-03 13:00 UTC);
        assert_eq!(
            runs("40 1 * * *", "Australia/Lord_Howe", howe, 24),
            ["03 14:40"]
        );
    }

    #[test]
    fn a_whole_year_has_one_run_a_day() {
        for zone in ["Europe/Berlin", "America/New_York", "Australia/Lord_Howe"] {
            let all = runs(
                "30 2 * * *",
                zone,
                datetime!(2026-06-15 12:00 UTC),
                365 * 24,
            );
            assert_eq!(all.len(), 365, "{zone}");
        }
    }

    #[test]
    fn strange_zones_are_refused() {
        for name in ["Mars/Olympus", "+5", "+99:00", "+ab:cd", "-é1:00"] {
            assert!(Zone::find(name).is_err(), "{name}");
        }
        assert!(Zone::find("US/Pacific").is_ok());
        assert_eq!(Zone::find(" ").unwrap(), Zone::utc());
    }
}
