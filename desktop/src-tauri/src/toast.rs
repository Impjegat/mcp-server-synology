//! Makes Windows show this app's notifications.
//!
//! Windows drops, without an error, the notifications of an app whose id (AppUserModelID)
//! it does not know. An installer makes an id known through a Start menu shortcut that
//! carries it; this app has no installer, so it registers the id itself: one key with the
//! app's name, for this Windows account only.

/// Register `id`, the one `tauri-plugin-notification` sends notifications under (the
/// `identifier` in tauri.conf.json). Without it the app works as before, unannounced, so
/// a failure is not reported.
#[cfg(windows)]
pub fn register(id: &str) {
    let _ = write(id, "Synology Broker");
}

#[cfg(not(windows))]
pub fn register(_id: &str) {}

#[cfg(windows)]
fn key(id: &str) -> windows::core::HSTRING {
    format!("Software\\Classes\\AppUserModelId\\{id}").into()
}

#[cfg(windows)]
fn write(id: &str, name: &str) -> windows::core::Result<()> {
    use windows::core::w;
    use windows::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};

    let value: Vec<u16> = name.encode_utf16().chain([0]).collect();
    unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            &key(id),
            w!("DisplayName"),
            REG_SZ.0,
            Some(value.as_ptr().cast()),
            (value.len() * 2) as u32,
        )
    }
    .ok()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows::core::HSTRING;
    use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};
    use windows::UI::Notifications::ToastNotificationManager;

    /// Whether Windows knows the app: it answers for an app it knows, whatever the user's
    /// settings are, and has nothing to answer for one it does not.
    fn known(id: &str) -> bool {
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(id))
            .and_then(|notifier| notifier.Setting())
            .is_ok()
    }

    #[test]
    fn windows_knows_the_app_once_it_is_registered() {
        let id = format!("local.synology-broker.test-{}", std::process::id());
        assert!(!known(&id), "an app nobody registered is not known");
        write(&id, "Synology Broker test").unwrap();
        let after = known(&id);
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &key(&id)) }.ok().unwrap();
        assert!(after, "a registered app is known");
    }
}
