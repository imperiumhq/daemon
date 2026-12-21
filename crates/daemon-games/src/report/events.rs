use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use serde_json::{Map, Value, json};
use uuid::Uuid;

const QUIET_SECS: u64 = 10;
const LONGEST_SECS: u64 = 60;
const NAMED: usize = 20;

#[derive(Debug, Clone, Default)]
pub struct Event {
    pub server: Uuid,
    pub event: &'static str,
    pub user: Option<Uuid>,
    pub ip: Option<String>,
    pub subject: String,
    pub properties: Map<String, Value>,
}

struct Group {
    first: Event,
    subjects: Vec<String>,
    count: u64,
    began: u64,
    touched: u64,
}

#[derive(Default)]
pub struct Groups {
    open: Mutex<HashMap<(u64, &'static str), Group>>,
}

pub fn shown(event: &Event, at: u64) -> Value {
    json!({
        "server": event.server,
        "event": event.event,
        "user": event.user,
        "ip": event.ip,
        "at": at,
        "subject": event.subject,
        "properties": event.properties,
    })
}

impl Group {
    fn finish(self) -> Value {
        let mut event = self.first;
        if self.count > 1 {
            event.properties = Map::new();
            event.properties.insert("count".into(), json!(self.count));
            event
                .properties
                .insert("files".into(), json!(self.subjects));
        }
        shown(&event, self.began)
    }
}

impl Groups {
    fn lock(&self) -> MutexGuard<'_, HashMap<(u64, &'static str), Group>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn add(&self, session: u64, event: Event, now: u64) {
        let mut open = self.lock();
        let group = open.entry((session, event.event)).or_insert_with(|| Group {
            first: event.clone(),
            subjects: Vec::new(),
            count: 0,
            began: now,
            touched: now,
        });
        group.touched = now;
        if group.subjects.last() == Some(&event.subject) {
            return;
        }
        group.count += 1;
        if group.subjects.len() < NAMED {
            group.subjects.push(event.subject);
        }
    }

    pub fn ready(&self, now: u64) -> Vec<Value> {
        self.take(|_, group| {
            now.saturating_sub(group.touched) >= QUIET_SECS
                || now.saturating_sub(group.began) >= LONGEST_SECS
        })
    }

    pub fn ended(&self, session: u64) -> Vec<Value> {
        self.take(|of, _| of == session)
    }

    pub fn rest(&self) -> Vec<Value> {
        self.take(|_, _| true)
    }

    fn take(&self, which: impl Fn(u64, &Group) -> bool) -> Vec<Value> {
        let mut open = self.lock();
        let keys: Vec<_> = open
            .iter()
            .filter(|(key, group)| which(key.0, group))
            .map(|(key, _)| *key)
            .collect();
        let mut done: Vec<Group> = keys.iter().filter_map(|key| open.remove(key)).collect();
        done.sort_by_key(|group| group.began);
        done.into_iter().map(Group::finish).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(file: &str) -> Event {
        Event {
            event: "sftp.write",
            subject: file.into(),
            ..Default::default()
        }
    }

    #[test]
    fn many_files_of_one_session_are_one_event() {
        let groups = Groups::default();
        for n in 0..50 {
            groups.add(1, write(&format!("/plugins/{n}.jar")), 100);
        }
        groups.add(2, write("/a.txt"), 100);
        assert!(groups.ready(105).is_empty());
        let sent = groups.ready(110);
        assert_eq!(sent.len(), 2);
        let many = sent
            .iter()
            .find(|e| e["subject"] == "/plugins/0.jar")
            .unwrap();
        assert_eq!(many["properties"]["count"], 50);
        assert_eq!(many["properties"]["files"].as_array().unwrap().len(), NAMED);
        assert_eq!(many["at"], 100);
        let one = sent.iter().find(|e| e["subject"] == "/a.txt").unwrap();
        assert_eq!(one["properties"], json!({}));
        assert!(groups.rest().is_empty());
    }

    #[test]
    fn a_long_upload_is_told_along_the_way() {
        let groups = Groups::default();
        for at in 0..=60 {
            groups.add(1, write(&format!("/{at}")), at);
        }
        assert_eq!(groups.ready(60).len(), 1);
    }

    #[test]
    fn a_closed_session_is_told_at_once() {
        let groups = Groups::default();
        groups.add(1, write("/a"), 5);
        groups.add(1, write("/a"), 5);
        groups.add(2, write("/b"), 5);
        let ended = groups.ended(1);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0]["properties"], json!({}));
        assert_eq!(groups.rest().len(), 1);
    }

    #[test]
    fn a_rename_keeps_where_it_went() {
        let groups = Groups::default();
        let mut event = write("/old");
        event.event = "sftp.rename";
        event.properties.insert("to".into(), json!("/new"));
        groups.add(1, event, 5);
        assert_eq!(groups.rest()[0]["properties"], json!({"to": "/new"}));
    }
}
