use std::collections::VecDeque;
use std::sync::Mutex;
use time::{format_description, OffsetDateTime};

const MAX_LOG_LINES: usize = 200;

pub struct LogRing {
    inner: Mutex<VecDeque<String>>,
    echo_stderr: bool,
}

impl LogRing {
    pub fn new(echo_stderr: bool) -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)),
            echo_stderr,
        }
    }

    pub fn log_line(&self, msg: impl AsRef<str>) {
        let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
        let fmt = format_description::parse_borrowed::<2>("[hour]:[minute]:[second]")
            .expect("valid time format");
        let ts = now.format(&fmt).unwrap_or_else(|_| "00:00:00".to_string());
        let line = format!("{} {}", ts, msg.as_ref().trim_end_matches(&['\r', '\n'][..]));

        if self.echo_stderr {
            eprintln!("{}", line);
        }

        let mut guard = self.inner.lock().expect("log lock");
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    pub fn snapshot(&self) -> Vec<String> {
        let guard = self.inner.lock().expect("log lock");
        guard.iter().cloned().collect()
    }
}
