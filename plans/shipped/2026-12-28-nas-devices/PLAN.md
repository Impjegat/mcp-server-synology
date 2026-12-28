# Name and choose your Synology NAS

Status: Shipped — PR #47
GitHub PR: [Impjegat/mcp-server-synology#47](https://github.com/Impjegat/mcp-server-synology/pull/47)
Initiated: 2026-12-28

The app calls a NAS by its model (DS923+) instead of `nas1`, and Settings gains a Synology devices section. `nas1` stays as the hidden key the policy, sessions and folder limits use.

1. **Show the model name.** Read the model just after a sign-in, keep it in settings.json, show it on every page, in the log and to AI clients (which may use the name or the key), and give each NAS its own client list under its name and account.
2. **Choose and manage devices in Settings.** One active device at a time (`active_nas`); each device has its own client list, folders, write access and trusted certificate; add, rename, edit and remove, each confirmed with the passkey. A new device starts with no folders and no write access, and switching ends the old device's sessions.
3. **Find devices on the network.** A Find button fills in the address; typing one always works.

Not verifiable without the owner's NAS: the exact model text it reports to the AI account, whether it announces itself on the network, and that the broker's account can write settings.json.
