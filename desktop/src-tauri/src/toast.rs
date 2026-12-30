//! Makes Windows show this app's notifications.
//!
//! Windows shows no banner, and reports no error, for an app whose id (AppUserModelID) it
//! does not know. Tried on Windows Server 2022: no banner before this key was there, one
//! with the app's name after. Nothing Windows answers tells the two apart (the notification
//! counts as delivered either way), so a test cannot see it. An installer makes an id known through a Start menu shortcut that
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
    use windows::core::w;
    use windows::Win32::System::Registry::{
        RegDeleteTreeW, RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ,
    };

    #[test]
    fn the_app_s_name_is_registered_under_its_id() {
        let id = format!("local.synology-broker.test-{}", std::process::id());
        // Twice: it is done at every start.
        write(&id, "An older and longer name").unwrap();
        write(&id, "Synology Broker").unwrap();

        let mut value = [0u16; 64];
        let mut bytes = std::mem::size_of_val(&value) as u32;
        let read = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                &key(&id),
                w!("DisplayName"),
                RRF_RT_REG_SZ,
                None,
                Some(value.as_mut_ptr().cast()),
                Some(&mut bytes),
            )
        };
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &key(&id)) }.ok().unwrap();

        read.ok().unwrap();
        let length = bytes as usize / 2 - 1; // without the final zero
        assert_eq!(String::from_utf16_lossy(&value[..length]), "Synology Broker");
    }
}
