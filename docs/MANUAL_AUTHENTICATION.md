# Manual authentication

How to use this server so that **your NAS password and one-time code never pass through an AI application**. You type them yourself, on a page only you can open, and the AI is told only whether the NAS is connected.

This is the recommended way to run the server. The older mode, where the server logs in with a password it is given in `.env` or `settings.json`, still exists and is described under [Legacy mode](#legacy-mode).

## What changes

| | Legacy mode | Manual authentication |
|---|---|---|
| Where the NAS password is | In `.env` or `settings.json`, readable by whatever can read that file | Nowhere on disk. You type it into a private page; it is used once to sign in and then forgotten |
| What the AI application launches | The full server, with the password in its environment or files | A small adapter that holds no NAS credential and cannot sign in |
| Who holds the NAS session | The server process the AI application started | A separate **broker** the AI application cannot reach except through the adapter |
| What happens when a session expires | The server logs in again by itself | The AI is told `AUTHENTICATION_REQUIRED`; you sign in again, privately |
| Tool that takes a password | None | None |

## The three pieces

```
  AI application ──stdio──▶ adapter ──HTTPS + client token──▶ broker ──HTTPS──▶ NAS
   (Claude, ...)         holds no NAS             holds the DSM sessions,
                          credential              enforces the policy
                                                       ▲
                                  you, on a trusted device: passkey, then NAS password (+ code)
                                              (the private login page)
```

- **The adapter** (`adapter_main.py`) is what an AI application starts. It forwards the tool list and tool calls to the broker with this application's own *client token* and returns the answer. It has no NAS password, no session, no fallback and no way to sign in. If the broker is down, the model is told so.
- **The broker** (`broker_main.py`) holds the DSM sessions in memory only. It decides, per client, which NAS units, which tools and which folders are allowed, and it ends sessions on a timer.
- **The private login** is a separate page on the broker, on its own port. You open it with a passkey on a device you trust, see who is asking for what, and only then type your NAS password and code. A short-lived worker process uses them to sign in and exits.

Two different things authorize two different things:

| | What it allows | Who may hold it |
|---|---|---|
| Client token | Calling the tools the policy allows, for the NAS units and folders it allows | The AI application's adapter. It is *not* a login: it cannot sign in, read a session or open the private page |
| Your passkey, then your NAS password and code | Signing in to the NAS | You, and nobody else. Never an AI application |

## Who does what

Most of this guide is things **you** do, on purpose, because they are the steps an AI must not take for you.

| Step | You | The software |
|---|---|---|
| Choose and prepare the broker host | ✔ | |
| Create the NAS account for the integration, and its settings file | ✔ | |
| Make the TLS certificate | ✔ | |
| Make client tokens, write the policy | ✔ | `broker_main.py new-token` prints a token and its digest |
| Start the broker | ✔ | Refuses to start without TLS and a valid policy |
| Enrol your passkey | ✔ (needs a code made on the broker host) | One-time code, single use, expires |
| Register the adapter in each AI application | ✔ | The adapter refuses to start if a NAS credential is in its environment |
| Sign in to the NAS | ✔ (private page) | The AI is told `AUTHENTICATION_REQUIRED` until you have |
| Rotate the old password, enrol one-time codes | ✔ | |
| Hold the session, enforce folders and tools, expire sessions | | ✔ |

An AI assistant helping you with this can write files and explain steps. It should **not** be given the new password or a one-time code, and it should not run the commands on the broker host that print codes or tokens.

## Where the broker runs

This decides whether the whole thing is worth anything, so read it before you enter a real password anywhere.

The broker is only protected from the AI application if the AI application **cannot**:

- read the broker's files, memory, configuration, logs or the private login's state;
- edit the broker's code, dependencies, start-up command, policy, TLS setup or login page;
- administer the broker's host: over SSH, Docker, a mounted socket, a management API, remote execution, shared folders, backups or another connected tool;
- use your private device, its password manager, its authenticator or your recovery material;
- get the broker to run changes from a repository the AI application can edit.

**A separate machine** that the AI application's account has no access to is the straightforward answer. A broker on the NAS itself, or on the computer the AI application runs on, is acceptable only after you have shown that the account the AI application acts as (and every tool it has: file shares, SSH, container management) cannot reach the broker's files or administer it. **A container is packaging, not proof of that.** If you cannot show it, do not describe the password as out of the AI's reach, and do not enter or rotate a real password into that design.

Quick checks, from the AI application's side, using a dummy file: put a file with a recognisable dummy value where the broker keeps its config and state, and confirm that the AI application's tools (file browsing, search, container logs, anything with a shell) cannot find or read it.

## Setting it up

Everything below runs on the broker host unless it says otherwise. Example names (`broker.example.lan`, `nas1`) are placeholders.

### 1. An account and folders for the broker

Create an account that nothing the AI application runs as can use, and three directories it owns, mode `0700`:

```
/opt/synology-broker/synology-mcp   settings.json and broker-policy.json (mode 0600)
/opt/synology-broker/tls            cert.pem and key.pem
/opt/synology-broker/state          written by the broker: owner.json (your public passkey)
```

The broker looks for `settings.json` in `$XDG_CONFIG_HOME/synology-mcp/`, so running it directly means `XDG_CONFIG_HOME=/opt/synology-broker`. The container template mounts the first directory at `/config/synology-mcp` and sets that for you.

### 2. The NAS account and `settings.json`

Use a **dedicated NAS account for this server**, not your own. DSM's monitoring APIs generally need an administrator, so decide with eyes open: with an administrator account, the tools you allow and the folders in the policy are the limit on what the AI can do, because DSM itself will let that account do more. Give the account only the DSM application privileges it needs.

`settings.json` says where the NAS is and which account to offer when a client signs in (you can choose another one there, per client; it is remembered in the entry's `accounts`). **It holds no password** and the broker refuses it if it does (naming the setting, never the value). See [`config/settings.broker.example.json`](../config/settings.broker.example.json):

```json
{
  "synology": {
    "nas1": { "host": "nas.example.lan", "port": 5001, "username": "mcp-reader", "note": "Primary NAS" }
  },
  "server": { "restricted_mode": true, "verify_ssl": true }
}
```

**What a NAS is called.** `nas1` is only its key: the policy and the sessions use it, and you rarely see it. Just after the first sign-in the broker asks the NAS for its model and writes it into the entry as `model` (with the NAS's own name as `hostname`), and from then on the private page and the AI applications say, for example, *DS923+*. Add `"name": "Office"` to call it something else. A NAS added on the settings page without a name is called *Synology* until you give it one. Two units of one model are told apart by their own names. AI applications may use either the name or the key. If the file cannot be written, the model is remembered until the broker stops.

Put it in the first directory above, mode `0600`, owned by the broker's account (the broker refuses a settings file another account owns or others can read). Connections are HTTPS only, and the NAS's certificate is always verified: `verify_ssl` must be `true` (the default) or, for a NAS with a private certificate, the path of the CA bundle that signed it (a file or a directory, and it must exist). The broker refuses to start with `false`, an empty value or a CA path that is not there, because your password and code travel over that connection. The broker also refuses to follow a redirect from the NAS, so a wrong address or port is an error, not a detour.

### 3. A TLS certificate for the broker

The adapters talk to the broker over HTTPS, and your browser talks to the private page over HTTPS, so the broker needs a certificate valid for the exact name they use (`BROKER_HOST`). Use a certificate from a CA your devices already trust, or make a small private CA and give its *public* certificate to each adapter (`ca_file`). Keep the broker's private key (`key.pem`) readable only by the broker's account.

The broker will not start without TLS. (`--allow-plain-http-loopback` exists for local testing on `127.0.0.1` only.)

### 4. A token for each AI application

Make one token per application, so each can be revoked and scoped on its own:

```bash
python broker_main.py new-token
```

It prints the token, to hand to that application's adapter **once, over a private channel**, and its SHA-256 digest, which is all that goes in the broker's policy. The broker never stores a token. It also suggests an `expires` date a year ahead, because a token is a grant and every grant says when it ends (next step).

### 5. The policy

One file, read at start-up, never writable by the AI. See [`config/broker.example.json`](../config/broker.example.json):

| Setting | Meaning |
|---|---|
| `clients.<name>.token_sha256` | The digest from step 4 |
| `clients.<name>.expires` | **Required.** When this client's grant ends: a date (`2027-06-30`, good through the whole of that day, UTC) or a datetime with a time zone (`2027-06-30T12:00:00Z`), at most a year after the broker starts and not before the year 2000. From then its token is refused. See [Renewing or revoking a client](#renewing-or-revoking-a-client) |
| `clients.<name>.nas` | The NAS units (names from `settings.json`) this client may use |
| `clients.<name>.tools` | The tools it may call. Omit it for the default set: browsing, file reading and monitoring ([`TOOL_CATALOG.md`](TOOL_CATALOG.md), "On by default") |
| `clients.<name>.tools_by_nas` | Per NAS, the tools it may call there in place of `tools`, so that access on one NAS says nothing about another. The settings page writes it |
| `clients.<name>.folders` | Per NAS, the folders it may reach, each with what may be done in it: `{"path": "/docs", "write": true, "delete": false}`. `write` allows creating, renaming and moving; `delete` also needs `write`; both are off unless they say `true`. If one listed folder is inside another, the inner one decides for what is in it. A plain path (`"/docs"`, the older form) still works and allows what the client's `tools` can do. Anything outside is refused, including through symbolic links. A folder listing or a search shows only what is inside, and the NFS share list only the shares these folders reach (a share that merely holds one of them appears by name alone, with none of its NFS rules) |
| `clients.<name>.disconnect` | Whether it may end a session (default `true`) |
| `deny_paths` | Folders refused for every client, however they are reached: a symbolic link, or a second share onto the same place, that leads into one is refused too |
| `session` | `idle_seconds` (default 900), used only for a NAS whose own **Logout timer** is not known, `absolute_seconds` (default 28800, never extended by use) and `pending_seconds` (default 3600) for the NAS sessions (the last is how long a request to sign in is kept, at most 24 hours); `owner_idle_seconds` (default 600) and `owner_absolute_seconds` (default 3600, at most 24 hours) for your own sign-in to the private page. `by_nas` holds the `absolute_seconds` and `pending_seconds` of one NAS where they are not the general ones: `{"nas1": {"absolute_seconds": 14400}}`. The [settings page](#changing-settings-from-the-private-page) edits the `owner_` pair and `by_nas` |
| `restricted_mode` | `true` or `false`. When present it decides whether restricted mode applies, in place of `settings.json`. The ticks on the settings page set it |

Two things worth knowing:

- The broker applies **restricted mode as well as the policy**. To give a client a tool that changes things, the tool must be in its entry and restricted mode must be off: `RESTRICTED_MODE=false` or `"restricted_mode": false` in `settings.json`, or `"restricted_mode": false` in the policy, which wins when it is present. The ticks on the settings page edit the entry and the policy's value together, so a grant made there works without a second file. Restricted mode is the better default.
- No tool takes a password, and the account, group and permission tools are off by default.
- Folders are judged twice: by the path that was asked for, and by where DSM says it really is. A denied folder is placed the same way, so a link into it is refused. Where DSM will not say where something is (a folder it will not locate, or an entry in a listing with no real location), the answer is no: that entry is left out, and if it is a denied folder that cannot be located, nothing is served until it can be. DSM's answer for an allowed root is remembered for five minutes, so a root moved or replaced by a link takes up to that long to be seen; a denied folder is asked about on every request, so a swap there is seen at once.

### 6. Start the broker

With the container template (see [`deploy/broker/`](../deploy/broker/)):

```bash
cd deploy/broker
cp broker.env.example broker.env       # host name, uid/gid, bind addresses, directories
docker compose --env-file broker.env up -d --build
```

Or directly:

```bash
XDG_CONFIG_HOME=/opt/synology-broker \
python broker_main.py serve --policy /opt/synology-broker/synology-mcp/broker-policy.json \
  --host 0.0.0.0 --port 8443 --allowed-host broker.example.lan:8443 \
  --tls-cert /opt/synology-broker/tls/cert.pem --tls-key /opt/synology-broker/tls/key.pem \
  --private-origin https://broker.example.lan:8444 --private-port 8444 \
  --private-allowed-host broker.example.lan:8444 --rp-id broker.example.lan \
  --owner-store /opt/synology-broker/state/owner.json
```

The private page is on its own port. Publish it only to the devices you will sign in from; the MCP port is the one the adapters reach.

A broker nobody has signed in to is *ready*, not unhealthy: `/healthz` and `/readyz` say nothing about the NAS, the clients or any session. On the private port `/healthz` also gives a `level`, a small number that says how new the private page is; the [desktop app](../desktop/README.md) reads it to tell when the broker is older than the app and offers to update it.

### 7. Enrol your passkey

Do this once, from a device you trust (a phone or computer with a passkey you control):

1. On the broker host, run `python broker_main.py enroll --owner-store /opt/synology-broker/state/owner.json new-code`. It prints a one-time code, valid for ten minutes, usable once. With the container: `docker compose --env-file broker.env exec broker python broker_main.py enroll --owner-store /state/owner.json new-code`.
2. On your trusted device open `https://broker.example.lan:8444/enroll`, type the code, and create the passkey.

The code can only be made on the broker host, which is why an AI application elsewhere cannot enrol itself. To add a second device later, run `new-code --add-device`, or use **Add a passkey** on the settings page, which asks for a passkey you already have instead of a code ([below](#adding-a-passkey-from-the-private-page)). `enroll list` shows the enrolled passkeys and `enroll revoke ID` removes one. The broker stores only public keys.

### 8. Register the adapter in each AI application

Write the adapter's settings, for example `~/.config/synology-mcp/adapter.json` ([`config/adapter.example.json`](../config/adapter.example.json)):

```json
{
  "broker_url": "https://broker.example.lan:8443/mcp",
  "token_file": "~/.config/synology-mcp/broker.token",
  "ca_file": "/etc/synology-mcp/broker-ca.pem"
}
```

- `token_file` holds this application's token (from step 4) and is read on every call, so replacing it needs no restart. Make it readable only by you; the adapter warns at start-up if other accounts can read it. Or use `token_env` to name an environment variable instead.
- `ca_file` is the CA that signed the broker's certificate, only if your devices do not already trust it.
- There is no setting for a NAS credential. The adapter refuses a setting named like a password, token or session, and **it will not start if `SYNOLOGY_PASSWORD`, `SYNOLOGY_OTP_CODE` or `SYNOLOGY_DEVICE_ID` is in its environment**, because a registration that still carries a password is exactly what this removes.

Then point each application at the adapter. **Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "synology": {
      "command": "python",
      "args": ["/path/to/mcp-server-synology/adapter_main.py", "--config", "/path/to/adapter.json"]
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add --scope user synology -- python /path/to/mcp-server-synology/adapter_main.py --config /path/to/adapter.json
```

Any other application that launches a stdio MCP server works the same way. With Docker, run the adapter image (`docker build --target adapter`) with the config and token mounted read-only:

```json
{
  "command": "docker",
  "args": ["run", "--rm", "-i",
           "-v", "/path/to/adapter.json:/config/adapter.json:ro",
           "-v", "/path/to/broker.token:/run/secrets/broker-token:ro",
           "-v", "/path/to/broker-ca.pem:/config/broker-ca.pem:ro",
           "synology-mcp-adapter", "--config", "/config/adapter.json"]
}
```

(set `token_file` to `/run/secrets/broker-token` and `ca_file` to `/config/broker-ca.pem` in that config).

Restart the application. It should list the tools straight away, even before you have signed in, and `synology_status` should say it is waiting for you.

## Using it

1. Ask the AI something that needs the NAS. The first call that needs a session is answered `AUTHENTICATION_REQUIRED`, and the AI tells you to sign in. It **does not and must not** ask you for your password: this server gives it nowhere to put one.
2. Open the private page on your trusted device and sign in with your passkey. You see a table of clients and NAS units; the one waiting says so.
3. Choose **Sign in** (or **Continue**). Before you type anything, it shows which NAS it is for, which client asked and the account to sign in as. Check that it is what you expect.
4. Type your NAS password, and the verification code if the account uses one. Submit. The worker signs in, hands the session to the broker and exits; the password is not kept.
5. Ask the AI again.

**How long it lasts.** A session ends after 15 minutes without use or 8 hours in all, whichever comes first (use never extends the 8 hours, which the policy can change). The unused time is the NAS's own **Logout timer** (*Control Panel > Security* in DSM, 15 minutes unless you changed it), because DSM ends unused sessions by it whatever the broker says. It is one setting for everybody who signs in to that NAS. The broker reads it at each sign-in, and while a client uses the NAS (once a minute at most), and keeps it as `logout_minutes` in the NAS's entry in `settings.json`, so a change in DSM counts from the next time a client uses the NAS or signs in. If the NAS does not tell the account its timer, the policy's `idle_seconds` is used. A call that is still running keeps its session in use. When a session has ended, the client is asked to sign in again at its next call, and the log says what the NAS answered. Restarting the AI application does not extend it and does not end it. The page's **Disconnect** button, or the `synology_logout` tool if the client may use it, ends it at once and logs out of the NAS. Either also withdraws a sign-in that is still being made, and so does cancelling the request from the front page, or letting it expire: a password you have just submitted cannot complete a connection you have just ended, and a session the NAS opened for it is logged out again, never used. Submit once; a second submit while the first is still running is told to wait.

**If you mistype.** Three wrong answers in five minutes lock that sign-in for ten, well inside what DSM's own auto-block tolerates, and a locked sign-in does not contact the NAS. Asking for a code, an unreachable NAS and a certificate problem do not count against you.

### More on the private page

Beyond signing in one client at a time, the page (and the [desktop app](../desktop/README.md), which shows it in a window of its own) has:

- **Clients** (`/`): one tab for each NAS, also when there is only one. A tab lists the clients with the NAS account each is signed in with there (a dash when it is not signed in; the hover text of an account says how long the session has left), a card for each folder (its hover text gives the full location and what the client may do in it), and a dot for the expiry date. Tick one client, several or the whole list, then **Sign in** or **Disconnect**; both act on the open tab only. A client that asks to sign in, on any device, gets a bar at the top of the page with **Sign in** and **Dismiss**; a yellow dot on another tab means a client is waiting there. A request is kept for as long as *Keep a request to sign in for* in Settings says (an hour to begin with); a change there also holds for requests already waiting.
- **The sign-in window** asks for the account name, its password and its verification code. With several clients ticked it takes them one by one: the next one starts, with empty fields and its own account, once the one before is signed in, and closing the window keeps the ones already done. Each client can use a different NAS account; choose one that was used before or **Another account...**, and it is remembered for that client once the NAS has accepted it. The password and code are only in the window's fields and are cleared after every step.
- **The dot** under *Expiry date* is green while the client's grant is current, yellow when it ends within two weeks, and red once it has ended (the hover text gives the date). The page refreshes by itself without keeping your own sign-in alive, and a password being typed is never lost to a refresh.
- **Log** (`/log`): who did what, in plain words: each AI client's calls, your own sign-ins and changes, and every problem, in red. Click a line with an arrow to see the command behind it. A password or code is never shown, and of the text of a file only its size. **Show technical lines** adds what the broker's parts say about themselves, each explained, with the original under it. To copy, highlight the text, right-click and choose Copy. The log is kept in memory only (the last 400 entries, and as many technical lines), redacted like the rest, and starts empty when the broker starts; the commands are not printed to the terminal either. Requests the page and the desktop app make by themselves every few seconds are left out unless they fail.
- **`/attention`**: four numbers and nothing else, with no sign-in needed, so a tray icon can notify you after your page session has ended: sign-ins waiting, sessions live, sessions about to reach their absolute limit, and grants that have ended or end within two weeks. It names no client, NAS or session. It sits behind the same Host check as every route on the private port, so a web page cannot read it by rebinding a name to the port, and it carries no cross-origin permission. It does tell any program on this computer that can reach the port that a session is live, so keep the private port on loopback (the default, when neither `--host` nor `--private-host` says otherwise) or reachable only from your own devices.

## Changing settings from the private page

`/settings` has two tabs. **Devices** has a card for each NAS with its name, address and what each client may do there, saved together with one **Save**; **Security** has your own sign-in's times, a card for each NAS with its session times, and your passkeys. It chooses and manages the NAS units ([below](#choosing-and-adding-a-nas)). Apart from that it changes three things, and only these: **how long sessions last** (your own sign-in to the page, the NAS sessions the broker holds, and how long the banner for a sign-in request stays; how long a NAS session may be unused can only be read there, is empty until a client has signed in to that NAS, and is set in DSM by its Logout timer), **which folders each client may reach and what it may do in them**, and **which of the other tools it may use**. Everything else in the policy (who the clients are, their token digests, when their grants end, `deny_paths`) is carried over exactly.

Each client has a table with a row per category of tools (the categories of the [README](../README.md)) and a tick for **Read**, **Write** and **Delete**. A tick with a dash means some of them, and the **Tools** column says how many are on. The **i** lists the tools of a category, each with a tick of its own. Deleting takes writing and writing takes reading, so ticking one also turns on what it needs where there is none of it yet, and unticking one turns off what needs it; under Authentication the two are independent. An update never gives a client more: it keeps exactly the tools it had until you change a tick.

**File System Operations** has the folders under it, which its arrow folds away. Listing a folder gives reading there, so that tick is fixed; **Write** (create, rename and move) and **Delete** are ticked per folder, and the ticks on the category's own row set all folders at once. Be careful with Write on **Container Manager**: a container can be given any folder of the NAS, also one that the client may not reach itself. **Sign out** is one setting for all of a client's devices.

A save is two steps. The page first says what it would change, then asks for **your passkey again**, bound to exactly that change; only the passkey's answer lets the broker apply it. A wrong, cancelled, expired or replayed passkey changes nothing. The new policy is checked by the same parser that reads it at start-up before anything is written, written to a temporary file and moved into place in one step, and the old file is kept beside it as `broker-policy.json.previous`. A file edited by hand between the two steps is not overwritten.

It takes effect at once, with no restart: each client's tools and folders are the new ones on its next call, and clients stay connected, because a NAS session is not an authorization (that is judged on every call). Changing a session limit applies to sessions already open: shortening can end one immediately, and lengthening lets one run longer than it was promised. **The broker itself enforces it for each folder**, by the path that was asked for and by where DSM says it really is: moving a file away needs delete access where it was if it could be deleted where it goes, and deleting or moving a folder needs that access for every listed folder inside it. With no folders, nothing can be created.

The policy file must be writable by the broker's own account. The container template mounts the configuration directory read-only (`:ro`), and then the page says the policy is read-only and offers no save; remove `:ro` from that mount if you want to use the page there, and accept that the broker can then rewrite its own policy. Client tokens and grants are never changed from the page, so adding or revoking a client, and renewing a grant, stay file edits and a restart.

### Choosing and adding a NAS

The **Devices** tab of the settings page holds every NAS the broker knows. Each action says what it would do and then asks for your passkey, like the other settings.

- **Every device is in use at once.** Each client has its own folders, access, account and session on each one, and an AI application says which NAS it means when it is connected to more than one.
- **Add a device** takes a name (*Synology* if you leave it empty), an address and a port. It never takes a password; the account is chosen when a client signs in. Every client can then sign in to it, with no folders and only the tools that read until you add some. **Find on my network** fills in the address of a Synology that answers there; a firewall, a router or a container network can keep it from hearing one, and typing the address always works.
- **The certificate** is checked before a device is added or moved to another address, with a request that carries nothing secret. If nothing vouches for it, you are shown its SHA-256 fingerprint and can approve it for that one NAS; compare it with DSM's (Control Panel, Security, Certificate). The fingerprint is kept as `certificate_sha256` in the NAS's entry, and from then on the broker talks only to a NAS with exactly that certificate. The name it was issued for and its end date then do not matter (you are told both when you approve it), so the certificate DSM makes for itself works with an IP address. When a NAS has renewed its own certificate, **Check certificate** lets you approve the new one; otherwise it says that the certificate is in order and when you approved it (kept as `certificate_approved`).
- **Save** changes the name, address or port and what the clients may do on that device, all with one passkey check. Another address or port ends that NAS's sessions.
- **Remove** ends the sessions there and takes the device, and what clients could do on it, out of both files. The only device cannot be removed.

`settings.json` must be writable by the broker's own account for this, as the policy must be for the rest. The file before the last change is kept as `settings.json.previous`.

### Adding a passkey from the private page

The settings page lists the passkeys that sign you in (the name you gave each and the day it was added) and has **Add a passkey**. Use it to add a second device, or a passkey of a different kind: one kept by Windows Hello, for example, for a window that cannot use your password manager's.

It is three steps on one page, with nothing to type but a name. The page asks for **a passkey you already have**, in a check that is made for adding a passkey and is good for nothing else (it cannot save settings or sign anyone in, and a settings confirmation cannot add a passkey). Only then does your device create the new one, and the broker stores it only if it answers the challenge that check handed out. A wrong, cancelled, expired or replayed step adds nothing; a failed check counts against the same limit as a failed sign-in. Your device is told which passkeys exist already, so it will not make a second copy in the same place: choose somewhere else to keep the new one.

This is the one way a passkey can be added without the broker host: by an owner who is signed in **and** proves a current passkey at that moment. A signed-in browser alone is not enough. The first passkey is always enrolled with the code from the host, and removing one is still `enroll revoke` there. Starting an addition replaces a code that `new-code` printed and that was still unused.

## Renewing or revoking a client

A client token is a grant to call the broker's tools, and a grant ends. This is separate from a NAS session, which ends on its own idle and absolute deadlines above; renewing a grant never extends a session.

- **It ends by itself** at its `expires`, which is at most a year after the broker started. From then the token is refused: the broker answers 401 and the adapter reports `BROKER_UNAUTHORIZED`. It is checked on every request, so a grant that ends while a session is open is refused from the next call. At start-up the broker names, in its log, each grant that has ended or ends within two weeks (the client's name and the date, never the token).
- **To renew**, change that client's `expires` in the policy file to a later date (at most a year ahead of the restart) and restart the broker. The token does not have to change. To rotate it as well, run `broker_main.py new-token`, replace the digest, and give the new token to that application's adapter.
- **To revoke at once**, delete the client's entry (or replace its digest) and restart the broker.
- **A restart ends every NAS session**, because they are held in memory only, so every client has to be signed in again afterwards. Plan renewals for when that does not matter.
- **A year is the longest a grant can last**, so each client needs renewing at least yearly: three clients (Claude Code, Claude Desktop, Codex) means three dates. A grant that was forgotten is only that client's refusal; the broker still starts and serves the others.

## Turning on one-time codes (OTP)

Enrolling a code changes your NAS account, so you do it yourself, privately, after the sign-in above works. The server can describe the steps but must never see the authenticator's seed or your recovery material.

1. Decide which account this is and check that you have a working way back in if the code device is lost. Administrator and ordinary-user recovery differ; do not assume an email reset exists.
2. On your trusted device, sign in to DSM, open that account's security / two-step verification settings, scan the QR code with your authenticator and finish the check.
3. Keep the QR code, the seed and any recovery codes out of chat, files, shares and logs.
4. **Do not tick "trust this device".** The broker asks DSM for no reusable device token and takes a fresh code at each sign-in. The code is needed to sign in, not for every tool call.
5. Test with a few controlled attempts: a correct password and code signs in; a wrong or missing code does not.

If you use a password manager, use it on your trusted device only; do not give an AI application, or this server, access to your vault.

## Moving from the old setup

The old setup left your password in places an AI application can read. Cutting over means **removing it everywhere and then changing it**. In this order:

1. Bring the broker up and prove the checks in [Where the broker runs](#where-the-broker-runs), using dummy values.
2. Stop every old server: the containers, background processes and scheduled launchers. Their cached passwords and sessions must not survive.
3. Register the adapter in **every** application that started the old server. They are easy to miss: Claude Desktop's config, Claude Code's (`claude mcp list`), and any other launcher you installed.
4. Delete the old credentials: `.env` in the repository, `password`, `otp_code` and `device_id` in `settings.json`, and `SYNOLOGY_PASSWORD` or similar in any application's environment. Look in backups and history too; changing the password makes any copy useless but does not erase it.
5. Check from the AI application's side that it can see the tool list and status while disconnected, and cannot read or change the broker's files.
6. Only then, **change the NAS password in DSM yourself**, on your trusted device. Do not tell the new one to an AI application.
7. Sign out the old sessions and trusted devices in DSM. A password change does not necessarily end them.
8. Enrol one-time codes (above), sign in through the private page, and run a read-only health check, a folder check, a disconnect and an expiry check.

**Rollback.** If the new setup fails: stop the broker, let its sessions go, and leave the adapter disconnected. Restore a reviewed previous broker release if you have one. Do **not** put the old password-based server back as the automatic fallback, switch off TLS or codes, widen the folders, or turn off restricted mode to get things working.

## When something is wrong

What the AI reports, and what it means:

| Code | Meaning | What to do |
|---|---|---|
| `AUTHENTICATION_REQUIRED` | The NAS has no session | Sign in on the private page |
| `SESSION_STILL_ACTIVE` | The NAS refused one request as if signed out, but the sign-in still works and was kept; that request did nothing | Do not sign in again. If the same request keeps failing this way, it is a fault in the server: look at the broker's log |
| `AUTHORIZATION_DENIED` | The policy does not allow that tool, NAS or folder | Check the client's entry; this is by design |
| `BROKER_UNAVAILABLE` | The adapter cannot reach the broker | Is it running? Is `broker_url` right? Is the port reachable from here? |
| `BROKER_TIMEOUT` | The broker did not answer in time | Check the broker and the network; long searches are bounded |
| `BROKER_CERTIFICATE_ERROR` | The adapter does not trust the broker's certificate | Set `ca_file`, or fix the certificate's name |
| `BROKER_TOKEN_MISSING` | No token was found | Check `token_file` or `token_env` |
| `BROKER_TOKEN_INVALID` | The token is not shaped like one | It is too short, or has spaces or line breaks in it |
| `BROKER_UNAUTHORIZED` | The broker does not accept this token | Is its digest in the policy? Was it rotated? Has its grant ended (the broker's log names it at start-up)? |
| `BROKER_REFUSED`, `BROKER_BUSY`, `BROKER_ERROR`, `BROKER_PROTOCOL_ERROR` | The broker refused, was busy, or answered unexpectedly | Look at the broker's log |

Other things people hit:

- **The adapter will not start and names `SYNOLOGY_PASSWORD`.** A registration still passes a credential. Remove it.
- **The broker will not start and names a setting.** The policy or `settings.json` is wrong, or `settings.json` contains a password. Messages name the setting, never a value.
- **"No owner enrolled" on the private page.** Run the enrol steps (step 7).
- **The passkey prompt does not appear.** The page must be opened at exactly the address in `--private-origin`, over HTTPS, and the certificate must be trusted by that device.
- **The NAS says the address is blocked.** DSM's auto-block caught repeated failures. Wait, or unblock it in DSM, and see the lockout above.

## What this protects, and what it does not

It protects **the password and one-time code** from an AI application and from anything an AI application can read: they are entered once on a page it does not control and are not stored. It limits **what an AI can do on the NAS** to the tools, units and folders in the policy, whatever the NAS account itself could do.

It does **not**:

- stop the AI from seeing what the allowed tools return. File contents and logs it reads go to the AI application and its provider. The [tool catalog](TOOL_CATALOG.md) marks those tools.
- help if the broker's host is not really out of the AI's reach. That is the whole assumption.
- stop someone who holds your trusted device and its passkey, or who can watch you type.
- remove the old password from backups and history. Changing it makes them useless.
- make an administrator NAS account less powerful than it is.

## Legacy mode

The single-process server that logs in with a stored password still works, for a machine you alone use: `main.py`, `docker-compose.yml` at the top of the repository, and `.env` or `settings.json` with `password`. It is a separate entry point, not a fallback: the adapter cannot start it, and the broker never reads a `.env`. If you keep it, understand that the password is readable by whatever can read those files.

## Reference

| File | What it is |
|---|---|
| `adapter_main.py`, `src/adapter/` | The adapter |
| `broker_main.py`, `src/broker/`, `src/private_auth/` | The broker and the private login |
| `config/adapter.example.json` | Adapter settings |
| `config/broker.example.json` | Broker policy |
| `config/settings.broker.example.json` | NAS endpoints for the broker |
| `deploy/broker/` | Container template for the broker |
| `Dockerfile` | `--target adapter`, `--target broker`, and `legacy` |
| [`TOOL_CATALOG.md`](TOOL_CATALOG.md) | Every tool, in plain language |
| `plans/shipped/2026-10-06-manual-authentication/PLAN.md` | The design and its reasoning |
