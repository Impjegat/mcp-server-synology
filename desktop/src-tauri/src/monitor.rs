//! Watches the broker in the background: is it up, and does anything need you?
//!
//! It asks two public endpoints on the broker's private port: `/healthz` (is it
//! running, and how new is it) and `/attention` (counts only). Neither needs, or
//! reveals, anything secret. The certificate is checked against Windows' own store and
//! the settings' `ca_file`; a broker that answers only when it is not checked is
//! reported as running with an untrusted certificate, and nothing else is read from it.

use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager, UserAttentionType};
use tauri_plugin_notification::NotificationExt;

use crate::alerts::{Alert, Attention};
use crate::commands;
use crate::state::{is_outdated, AppState, Inner, Phase, Stage, START_DEADLINE_SECONDS};
use crate::tray;

/// Misses in a row before a running broker is called stopped, so one slow reply is not.
const MISSES_BEFORE_STOPPED: u32 = 3;

pub fn spawn(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let delay = tick(&app).await;
            tokio::time::sleep(delay).await;
        }
    });
}

/// What a look at the broker found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// Answers, and its certificate verifies (against Windows' store, or the `ca_file`).
    /// `windows` is whether Windows' store alone accepts it, which is what a window sees.
    /// `level` is how new the broker says it is (0 if it does not say).
    Trusted { windows: bool, level: u32 },
    /// Answers, but only when its certificate is not checked.
    Untrusted,
    Down,
}

/// The level in a `/healthz` body: `{"status": "ok", "level": 1}`. A broker from before
/// levels says only that it is up, and anything else that is not this JSON object is
/// treated the same way: level 0, which is all that is known about it.
fn level_of(body: &[u8]) -> u32 {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|health| health.as_object()?.get("level")?.as_u64())
        .and_then(|level| u32::try_from(level).ok())
        .unwrap_or(0)
}

/// The broker's level if it answers `/healthz` over a connection `client` accepts.
pub(crate) async fn health(client: &reqwest::Client, base: &str) -> Option<u32> {
    let reply = client.get(format!("{base}/healthz")).send().await.ok()?;
    if !reply.status().is_success() {
        return None;
    }
    Some(reply.bytes().await.map(|body| level_of(&body)).unwrap_or(0))
}

/// A look that checks the certificate. `None` if the broker does not answer one.
async fn verified(state: &AppState) -> Option<Probe> {
    let base = &state.config.broker_url;
    let level = health(&state.client, base).await?;
    // Without a `ca_file` the two clients check the same thing. With one, the
    // `ca_file` may be what makes it verify, and a window has only Windows' store.
    let windows = state.config.ca_file.is_none()
        || health(&state.system_client, base).await.is_some()
        || dev_assume_windows_trusts();
    Some(Probe::Trusted { windows, level })
}

async fn probe(state: &AppState) -> Probe {
    if let Some(found) = verified(state).await {
        return found;
    }
    if health(&state.diagnostic_client, &state.config.broker_url).await.is_none() {
        return Probe::Down;
    }
    // It answers when its certificate is not checked. That is "untrusted" only if it
    // still fails a checked look now: a broker that came up between the two looks
    // above would otherwise be called untrusted until the next round.
    verified(state).await.unwrap_or(Probe::Untrusted)
}

/// Debug builds only, and only when this is set in the environment: carry on as if
/// Windows trusted a certificate that the `ca_file` verifies. It exists so that opening
/// the broker's page can be exercised on a development machine without adding anything
/// to Windows' certificate store. A release build has no such path.
#[cfg(debug_assertions)]
fn dev_assume_windows_trusts() -> bool {
    std::env::var_os("SYNOLOGY_BROKER_DEV_ASSUME_TRUSTED").is_some()
}

#[cfg(not(debug_assertions))]
fn dev_assume_windows_trusts() -> bool {
    false
}

async fn fetch_attention(state: &AppState) -> Option<Attention> {
    let url = format!("{}/attention", state.config.broker_url);
    let reply = state.client.get(url).send().await.ok()?;
    if !reply.status().is_success() {
        return None;
    }
    reply.json::<Attention>().await.ok()
}

/// Said while a broker this app started is alive but has stopped answering.
pub const NOT_ANSWERING: &str =
    "The broker is not answering. It is still running, and the app keeps checking.";

/// What one look at the broker changed.
#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    /// The look was taken before a start or stop and was not used.
    stale: bool,
    /// A broker this app started has just come up: its page opens by itself.
    just_started: bool,
    /// The broker was running and is not any more: its page is taken away.
    left_running: bool,
    alerts: Vec<Alert>,
}

/// Apply what a look found to the state. `generation` is the value `inner.generation`
/// had when the look began; `owned_alive` says whether the process this app started is
/// still running (a function, so tests need no real process).
fn apply(
    inner: &mut Inner,
    found: Probe,
    attention: Option<Attention>,
    generation: u64,
    broker_url: &str,
    owned_alive: fn(&Inner) -> bool,
) -> Outcome {
    // A start or a stop happened while this look was on its way: what it saw may be a
    // broker that has just been ended, which would otherwise be taken for one started
    // outside the app.
    if inner.generation != generation || inner.stop_check {
        return Outcome { stale: true, ..Outcome::default() };
    }
    let up = found != Probe::Down;
    let mut outcome = Outcome::default();
    let was_running = inner.phase == Phase::Running;
    inner.cert_untrusted = found == Probe::Untrusted;
    inner.windows_trusts = matches!(found, Probe::Trusted { windows: true, .. });
    inner.level = match found {
        Probe::Trusted { level, .. } => Some(level),
        Probe::Untrusted | Probe::Down => None,
    };
    if found == Probe::Untrusted {
        // Nothing to read counts from: the last ones would be stale.
        inner.attention = None;
    }
    match inner.phase {
        // While the update runs the old broker is stopped and nothing is waited for
        // here: `commands::start_broker` moves the start on, or ends it.
        Phase::Starting if inner.stage == Some(Stage::Updating) => {}
        Phase::Starting => {
            if up {
                inner.phase = Phase::Running;
                inner.stage = None;
                inner.message.clear();
                inner.starting_since = None;
                inner.misses = 0;
                inner.alerts.reset();
                outcome.just_started = inner.owned.is_some();
            } else if let Some(code) = inner.owned.as_ref().and_then(|o| o.exit_code()) {
                // A script that starts the broker elsewhere and ends with 0 is fine:
                // keep waiting. A failure is not.
                if code != 0 {
                    inner.phase = Phase::Error;
                    inner.stage = None;
                    inner.message =
                        format!("The start command ended with error code {code} before the broker answered.");
                    inner.owned = None;
                    inner.starting_since = None;
                }
            }
            if inner.phase == Phase::Starting
                && inner
                    .starting_since
                    .is_some_and(|t| t.elapsed() > Duration::from_secs(START_DEADLINE_SECONDS))
            {
                inner.phase = Phase::Error;
                inner.stage = None;
                inner.message =
                    format!("The broker did not answer at {broker_url} within {START_DEADLINE_SECONDS} seconds.");
                inner.starting_since = None;
            }
        }
        Phase::Running => {
            if up {
                inner.misses = 0;
                if inner.not_answering {
                    inner.not_answering = false;
                    inner.message.clear();
                }
            } else {
                inner.misses = inner.misses.saturating_add(1);
                if inner.misses >= MISSES_BEFORE_STOPPED {
                    // A start script that exits 0 and leaves the broker running elsewhere
                    // has no live process here, so such a broker is still called
                    // stopped after the misses (and found again once it answers).
                    if owned_alive(inner) {
                        // Slow, not gone (a long NAS call, say). Letting go of the process
                        // here would end it: its job ends what it holds when closed.
                        inner.message = NOT_ANSWERING.to_string();
                        inner.not_answering = true;
                    } else {
                        inner.not_answering = false;
                        inner.phase = Phase::Stopped;
                        inner.message = "The broker stopped by itself.".to_string();
                        inner.owned = None;
                        inner.attention = None;
                        inner.alerts.reset();
                    }
                }
            }
        }
        Phase::Stopped | Phase::Error => {
            if up {
                // Started some other way (the old shortcut, say): adopt it.
                inner.phase = Phase::Running;
                inner.message.clear();
                inner.misses = 0;
                inner.alerts.reset();
            }
        }
    }
    if inner.phase == Phase::Running {
        if let Some(now) = attention {
            outcome.alerts = inner.alerts.update(now);
            inner.attention = Some(now);
        }
    }
    outcome.left_running = was_running && inner.phase != Phase::Running;
    outcome.just_started = outcome.just_started && inner.windows_trusts && !is_outdated(inner.level);
    outcome
}

/// Whether the process this app started is still running.
fn owned_alive(inner: &Inner) -> bool {
    inner.owned.as_ref().is_some_and(|owned| owned.exit_code().is_none())
}

/// One round of checking. Returns how long to wait before the next.
pub async fn tick(app: &AppHandle) -> Duration {
    let state = app.state::<AppState>();
    let generation = state.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).generation;
    let found = probe(&state).await;
    // The counts are only read over a connection whose certificate was verified.
    let attention = if matches!(found, Probe::Trusted { .. }) {
        fetch_attention(&state).await
    } else {
        None
    };

    let (outcome, phase, snapshot) = {
        let mut inner = state.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let outcome =
            apply(&mut inner, found, attention, generation, &state.config.broker_url, owned_alive);
        (outcome, inner.phase, inner.attention)
    };
    if outcome.stale {
        // Look again soon, under the new generation.
        return Duration::from_secs(1);
    }
    if outcome.left_running {
        // Whatever ended it, its page goes with it, as after a stop from the app: the
        // next start must show the new broker's sign-in, not this one's last page.
        commands::retire(app);
    }

    for alert in outcome.alerts {
        if alert == Alert::Waiting {
            // Windows may be set not to show notifications: the taskbar button says it too,
            // until the window is opened. Nothing happens if the window is in front.
            if let Some(window) = app.get_window("main") {
                let _ = window.request_user_attention(Some(UserAttentionType::Critical));
            }
        }
        let _ = app.notification().builder().title(alert.title()).body(alert.body()).show();
    }
    tray::update(app, phase == Phase::Running, snapshot.as_ref());
    let _ = app.emit_to("main", "broker-status", state.status());
    if outcome.just_started {
        commands::spawn_open(app, "/");
    }

    if phase == Phase::Starting {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(state.config.poll_seconds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://localhost:8444";
    const UP: Probe = Probe::Trusted { windows: true, level: crate::state::REQUIRED_LEVEL };

    fn inner(phase: Phase) -> Inner {
        Inner {
            phase,
            stage: None,
            message: String::new(),
            owned: None,
            attention: None,
            alerts: crate::alerts::AlertState::default(),
            starting_since: None,
            misses: 0,
            cert_untrusted: false,
            windows_trusts: true,
            level: None,
            update_notice: String::new(),
            generation: 7,
            stop_check: false,
            not_answering: false,
        }
    }

    fn alive(_: &Inner) -> bool {
        true
    }

    fn gone(_: &Inner) -> bool {
        false
    }

    #[test]
    fn a_broker_the_app_started_that_is_slow_but_alive_is_kept() {
        let mut state = inner(Phase::Running);
        for _ in 0..(MISSES_BEFORE_STOPPED + 2) {
            let outcome = apply(&mut state, Probe::Down, None, 7, URL, alive);
            assert!(!outcome.left_running);
        }
        // Still running, and still the app's: letting go of the process would end it.
        assert_eq!(state.phase, Phase::Running);
        assert_eq!(state.message, NOT_ANSWERING);
        // It answers again: the warning goes.
        apply(&mut state, UP, None, 7, URL, alive);
        assert_eq!(state.phase, Phase::Running);
        assert_eq!(state.message, "");
        assert_eq!(state.misses, 0);
    }

    #[test]
    fn a_broker_whose_process_ended_is_stopped_and_its_page_retired() {
        let mut state = inner(Phase::Running);
        for _ in 1..MISSES_BEFORE_STOPPED {
            assert!(!apply(&mut state, Probe::Down, None, 7, URL, gone).left_running);
        }
        let outcome = apply(&mut state, Probe::Down, None, 7, URL, gone);
        assert!(outcome.left_running, "the page must be taken away");
        assert_eq!(state.phase, Phase::Stopped);
        assert_eq!(state.message, "The broker stopped by itself.");
    }

    #[test]
    fn a_look_taken_before_a_stop_does_not_bring_the_broker_back() {
        // The look began at generation 7; the app then stopped the broker (8).
        let mut state = inner(Phase::Stopped);
        state.generation = 8;
        let outcome = apply(&mut state, UP, None, 7, URL, gone);
        assert!(outcome.stale);
        assert_eq!(state.phase, Phase::Stopped, "taken for a broker started elsewhere");
        // A look taken after the stop that still finds one is believed.
        let outcome = apply(&mut state, UP, None, 8, URL, gone);
        assert!(!outcome.stale);
        assert_eq!(state.phase, Phase::Running);
    }

    #[test]
    fn no_look_is_used_while_stop_checks_the_broker_ended() {
        let mut state = inner(Phase::Stopped);
        state.stop_check = true;
        assert!(apply(&mut state, UP, None, 7, URL, gone).stale);
        assert_eq!(state.phase, Phase::Stopped);
    }

    #[test]
    fn a_broker_stop_could_not_end_keeps_its_explanation_while_it_answers() {
        // What `commands::stop` leaves when only the start script ended.
        let mut state = inner(Phase::Running);
        state.message = "the broker is still running".to_string();
        apply(&mut state, UP, None, 7, URL, gone);
        assert_eq!(state.phase, Phase::Running);
        assert_eq!(state.message, "the broker is still running");
        // Once it is gone the explanation is replaced.
        for _ in 0..MISSES_BEFORE_STOPPED {
            apply(&mut state, Probe::Down, None, 7, URL, gone);
        }
        assert_eq!(state.phase, Phase::Stopped);
        assert_eq!(state.message, "The broker stopped by itself.");
    }

    #[test]
    fn a_stale_look_changes_nothing_at_all() {
        let mut state = inner(Phase::Running);
        state.generation = 9;
        state.level = Some(1);
        let before = (state.phase, state.misses, state.level, state.windows_trusts);
        apply(&mut state, Probe::Down, None, 8, URL, gone);
        assert_eq!((state.phase, state.misses, state.level, state.windows_trusts), before);
    }

    #[test]
    fn leaving_running_any_other_way_is_not_counted_as_a_stop_from_here() {
        let mut state = inner(Phase::Starting);
        state.stage = Some(Stage::Waiting);
        let outcome = apply(&mut state, UP, None, 7, URL, gone);
        assert_eq!(state.phase, Phase::Running);
        assert!(!outcome.left_running);
        // Not started by this app (nothing owned): its page does not open by itself.
        assert!(!outcome.just_started);
    }

    #[test]
    fn the_level_is_read_from_healthz_and_an_old_broker_has_none() {
        assert_eq!(level_of(br#"{"status": "ok", "level": 1}"#), 1);
        assert_eq!(level_of(br#"{"level": 7, "status": "ok", "more": [1, 2]}"#), 7);
        // A broker from before levels, and anything that is not what is expected.
        assert_eq!(level_of(br#"{"status": "ok"}"#), 0);
        assert_eq!(level_of(b"ok"), 0);
        assert_eq!(level_of(b""), 0);
        assert_eq!(level_of(br#"{"level": "new"}"#), 0);
        assert_eq!(level_of(br#"{"level": -1}"#), 0);
        assert_eq!(level_of(br#"[1]"#), 0);
        assert_eq!(level_of(br#"{"level": 99999999999}"#), 0);
        assert_eq!(level_of(br#"{"level": 1.5}"#), 0);
    }
}
