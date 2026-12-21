//! A short record of what the broker's page did: the paths it moved to, its titles, its
//! loads and where the app placed it. Kept in `synology-broker-data/page-log.txt` beside
//! the app, to find out why the window sometimes stays on the passkey step.
//!
//! No secret is meant to go in: a path is written as its first part only (a login page's
//! path carries a request id, which is left out). A title is written as the page set it:
//! the broker's own pages use fixed names (Sign in, Clients, Settings, Log, ...), and any
//! other page shown (a browser error page, say) has its own. Nothing typed into the page
//! is ever seen by the app.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Past this size the log starts again, keeping the previous one as `page-log.old.txt`.
const LIMIT: u64 = 256 * 1024;

/// Lines waiting to be written. Past this many a line is dropped rather than waited for.
const QUEUE: usize = 256;

/// The one thread that writes, so a slow disk never holds up the page or `PAGE_LOCK`.
static WRITER: OnceLock<Mutex<SyncSender<String>>> = OnceLock::new();

fn path() -> Option<PathBuf> {
    Some(crate::data_dir()?.join("page-log.txt"))
}

/// One line for the log: a time, then `text` with control characters taken out and cut
/// to a readable length.
fn line(millis: u128, text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    let seconds = millis / 1000;
    let (h, m, s) = ((seconds / 3600) % 24, (seconds / 60) % 60, seconds % 60);
    format!("{h:02}:{m:02}:{s:02}.{:03} UTC  {clean}\n", millis % 1000)
}

/// Add a line. It is handed to the writing thread and never waited for; a log that
/// cannot be written is left alone: it must never stop the app.
pub fn note(text: &str) {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let writer = WRITER.get_or_init(|| {
        let (send, receive) = sync_channel::<String>(QUEUE);
        let _ = std::thread::Builder::new().name("page-log".into()).spawn(move || {
            for entry in receive {
                write(&entry);
            }
        });
        Mutex::new(send)
    });
    let _ = writer.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).try_send(line(millis, text));
}

fn write(entry: &str) {
    let Some(path) = path() else { return };
    if fs::metadata(&path).map(|m| m.len() > LIMIT).unwrap_or(false)
        && fs::rename(&path, path.with_file_name("page-log.old.txt")).is_err()
    {
        // Could not keep the old one: start again anyway, so the log never grows.
        let _ = fs::remove_file(&path);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(entry.as_bytes());
    }
}

/// A broker address as it goes in the log: the first part of its path, and `/…` where
/// more followed (an id, say), never the query.
pub fn path_of(url: &url::Url) -> String {
    let path = url.path().trim_start_matches('/');
    match path.split_once('/') {
        Some((first, rest)) if !rest.is_empty() => format!("/{first}/…"),
        Some((first, _)) => format!("/{first}/"),
        None => format!("/{path}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_the_time_and_no_control_characters() {
        // 2026-12-21 13:04:05.678 UTC
        let millis = 1_797_771_845_678u128;
        assert_eq!(line(millis, "title\r\nnext"), "13:04:05.678 UTC  title  next\n");
        assert_eq!(line(0, &"x".repeat(500)).len(), "00:00:00.000 UTC  ".len() + 200 + 1);
    }

    #[test]
    fn an_address_is_logged_without_its_query() {
        let url = url::Url::parse("https://localhost:8444/private/callback?code=secret#x").unwrap();
        assert_eq!(path_of(&url), "/private/…");
        let url = url::Url::parse("https://localhost:8444/login/0123abcd").unwrap();
        assert_eq!(path_of(&url), "/login/…");
        for (page, logged) in [("/", "/"), ("/settings", "/settings"), ("/log", "/log")] {
            let url = url::Url::parse(&format!("https://localhost:8444{page}")).unwrap();
            assert_eq!(path_of(&url), logged);
        }
    }
}
