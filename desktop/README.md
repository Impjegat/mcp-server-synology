# Synology Broker (desktop)

A small portable Windows app that replaces the shortcut, the two terminals and the browser tab you use to connect an AI client to the NAS through the [broker](../docs/MANUAL_AUTHENTICATION.md).

One `.exe` (about 4 MB), no installer. It:

- **starts the broker** as its own Windows account with no console window (you type that account's Windows password once; it is used for the instant it takes to start the broker and is not kept);
- **shows the broker's private page** (passkey, clients, settings, log) in the same window, never in your browser;
- **updates the broker's code** to the version the app was built from, when the broker is older;
- sits in the **tray** as a status light (grey stopped, green running, amber a client is waiting for you) and sends **notifications** when a client is waiting, a session is about to reach its limit, or a client's grant needs renewing. When a client starts waiting, the app's taskbar button flashes too, in case Windows is set not to show notifications.

It is a shell around the broker, not a second authority. It never sees your NAS password, one-time code or a NAS session: those are typed into the broker's own page. Settings (session times, folders, write access) are changed on that page and need your passkey again; the app has no way to change them.

## Using it

1. Copy `synology-broker.exe` to a folder you keep (it makes `synology-broker-data/` beside itself for the browser's data, so the folder is the whole app) and run it.
2. The window is a card with two steps. Type the Windows password of the broker's account and press **Start Broker** (step 1). A progress bar shows until the broker answers. If the app is newer than the broker, it updates the broker first, by itself: see [Updating the broker](#updating-the-broker).
3. Step 2 is the passkey: the broker's own sign-in page shows in the card and asks for it by itself (press its button to try again). Then the card becomes a sidebar (**Clients**, **Settings**, **Log**) with the broker's page beside it. When your sign-in ends by itself later, the card comes back and waits for that button.
4. **Clients** has one tab per NAS. Tick one client, several or all, and **Sign in** opens a window that asks for each one's NAS account, password and code in turn. **Disconnect** ends them. The last two columns are dots; hover over one to see what it means.
5. **Sign out** (bottom of the sidebar, or **Back** on the passkey step) stops the broker and returns to the Windows password. The app's version is underneath it. There is no other way to leave a signed-in page with the broker still running: the broker is meant to be started by this app and by nothing else.
6. **The X closes the app, and the broker with it.** Because that disconnects every client, the app asks first while a broker is running. While the broker is being updated it does not close at all, and says so: ending the update halfway could leave the broker's folder locked. The title bar has the sidebar toggle, Back and Forward through the pages you have visited, a dot for the broker's state (grey stopped, amber starting, green running, amber while a client is waiting, red for a problem), minimise, maximise and close.

Anything the app has to tell you is a card at the bottom of the window with an **×** to dismiss it. A dismissed card stays away until its cause goes and comes back. Two of them have a button, and you will meet both the first time:

- **"This broker is an older version"** with **Update Broker**: see [Updating the broker](#updating-the-broker).
- **"Windows does not trust the broker's certificate yet"** with **Trust certificate**: see [The broker's certificate](#the-brokers-certificate). Until then the passkey step stays empty and the sidebar's entries are greyed out, because the page cannot load.

`synology-broker-data\page-log.txt` records what the broker's page did: each path it moved to (without anything after `?`), its titles, its loads, and where the app placed it. It holds nothing typed into the page. It helps when the window stays on the passkey step after the passkey was given.

The tray icon has no Quit: its menu opens the broker's pages (Open Broker, Settings) and stops the broker, and a click shows the window.

If the broker stops answering for about half a minute but its process is still alive (a long NAS call can do that), the window says *The broker is not answering* and keeps checking; the app does not end it. If it never recovers, **Sign out** ends it. (This needs the start command to keep running while the broker runs, as `start-broker.cmd` does. A start command that launches the broker and exits leaves the app nothing to watch, so a broker started that way is called stopped after about half a minute without an answer, and found again when it answers.) If its process has ended, the window says it stopped by itself, and the next start shows a fresh sign-in.

If the broker is already running (started the old way), the app finds it and shows *Running*, but it cannot stop or update a broker it did not start, so **Sign out** is greyed out. That case is not meant to exist: the broker is to be started by this app only (the broker itself does not yet refuse to be started any other way).

## Settings file

Optional, `synology-broker-app.json` beside the `.exe`. Everything has a default and there is no secret in it:

```json
{
  "account": "BERNARD-PC\\synbroker",
  "start_command": "C:\\SynologyBroker\\start-broker.cmd",
  "broker_url": "https://localhost:8444",
  "ca_file": "C:\\path\\to\\broker-ca.pem",
  "broker_checkout": "C:\\SynologyBroker\\app\\mcp-server-synology",
  "broker_python": "C:\\SynologyBroker\\app\\venv\\Scripts\\python.exe",
  "poll_seconds": 10,
  "stop_broker_on_quit": true
}
```

- `account` defaults to `<this computer>\synbroker`; `start_command` to `C:\SynologyBroker\start-broker.cmd` (a `.cmd`/`.bat` runs through `cmd.exe`, anything else directly). The window does not print them, to stay uncluttered: **hover over the password label** to see exactly which command will be started as which account.
- `broker_url` must be `https` on this computer.
- `ca_file` is the **public** certificate of the CA that signed the broker's certificate: the same file your adapter calls `ca_file`. It must hold that one certificate and no other: a bundle of several is refused, because this is the certificate **Trust certificate** offers to Windows and which one that is must not depend on the order of a file. See [The broker's certificate](#the-brokers-certificate). Leave it out if Windows already trusts the broker's certificate.
- `broker_checkout` is the folder that holds the broker's code as a git checkout. It must be a full path, and it is refused if it holds a character a command line could misread (`" % & | < > ^ !`).
- `broker_python` is the broker's own Python, in its virtual environment: an update installs the new code's requirements with it (`pip install --no-input`, so it never waits for an answer). It must be a `python.exe` on a drive of this PC (not a share), and the same character rules as `broker_checkout` apply.
- An unknown or invalid setting is an error shown in the window, not ignored, because this file decides which account your password is used for.

## The broker's certificate

The broker serves HTTPS with a certificate from a private CA, which Windows does not know. Two things follow:

- **The app's own checks** (is the broker up, how new is it, does anything need you) verify that certificate. Without `ca_file` they cannot, and the window says the certificate is not trusted. With `ca_file` set they verify against that CA, and only for these checks: that alone adds nothing to Windows.
- **The app's window** is a browser engine, and a browser engine takes its trust from Windows, not from the `ca_file`. So for the broker's page to open in the app, Windows itself must trust the CA.

**Trust certificate** does that. It offers the `ca_file` certificate to the *Trusted Root Certification Authorities* store of **your Windows account only** (not the whole computer). **Windows then shows its own confirmation**, naming the certificate and its thumbprint, and adds it only if you answer Yes there; the app never adds anything by itself. The button is offered only while the broker is running and the `ca_file` is what verifies its certificate, so the certificate you are asked about is the one the broker really uses. Hovering over the button says what it does, and Windows' dialog says it again: a trusted root is trusted for **every** site that CA signs a certificate for, not only the broker.

Say Yes only if the CA's **private key** is out of reach of anything an AI tool can read: anyone holding it could mint a certificate that Edge and Chrome on your account would then trust. A CA made only to sign `localhost` for the broker, whose key was deleted once the broker's certificate existed (or that is limited to `localhost` with name constraints), is safe to trust. To undo it later:

```bash
certutil -user -delstore Root "Name of your broker CA"
```

## Updating the broker

The broker's code lives in a folder that only the broker's account can write, so an AI tool running as you cannot change it. The app can update it because you type that account's password.

So replacing `synology-broker.exe` is all there is to an update. At every start, with the password you type anyway, the app first asks git whether the broker's folder already holds the commit this app was built from, or a newer one. If it does, the broker simply starts; an older app never takes a newer broker back. If it does not, the window says *Installing the new version, then starting*, and the app runs one line as the broker's account, hidden, before it starts the broker as usual:

```text
git -C <broker_checkout> fetch origin <commit>
git -C <broker_checkout> show <commit>:requirements.txt > <broker_checkout>\.git\new-requirements.txt
<broker_python> -m pip install -r <broker_checkout>\.git\new-requirements.txt
git -C <broker_checkout> checkout --detach <commit>
```

`<commit>` is compiled into the `.exe`; nothing else is fetched and no branch is followed. The code is switched last, so if any step fails it is still the version it was. The app then starts that one, says so at the bottom of the window, and tries again at the next start. *Could not be downloaded* means the PC is offline, Git is not installed for that account, or the app was built from a commit that is not on GitHub. *Could not be installed* means the folder holds changes of its own, `broker_python` is missing, or a package could not be installed.

The broker also says how new it is (`level` in `/healthz`). If a running broker is older than this app needs, for example because it was started outside the app, the window says *This broker is an older version* and offers **Update Broker**, which stops it, so that the next start updates it.

### The version number

The version under **Sign out** is the app's own. It is raised with every release: the middle number for something new (0.6.0), the last for a fix (0.5.1). It is written in `tauri.conf.json`, `Cargo.toml`, `Cargo.lock`, `package.json` and `package-lock.json`, and a test checks that they agree.

What it needs, and does not do:

- **Git for Windows**, installed for all users, and a checkout whose `origin` is the repository on GitHub.
- An app **built from a commit that is on GitHub**. A build from a commit that was never pushed has nothing to fetch.
- **The broker's virtual environment** at `broker_python`. `pip install -r` leaves what is already installed alone and normally needs no network when nothing is missing (a pip setting of the broker's account can still make it ask its package index); it fetches only a dependency the new code adds. Installing a package can run that package's own setup code, as the broker's account: no more than the new broker code itself does when it starts, and only for the dependencies of the one commit compiled into the app.
- **A time limit.** The whole update is ended after 3 minutes, so a stalled download cannot keep the window from closing for longer than that.

## The passkey in the app's window

The window asks Windows for the passkey, as any app does. What it is offered depends on where your passkey lives:

- **Windows Hello** or a **security key**: offered directly.
- **A password manager** (1Password, Bitwarden): offered only if that manager is switched on as a passkey provider in Windows (*Settings > Accounts > Passkeys > Advanced options*, Windows 11 with the November 2025 update or later). A passkey held only by a browser extension is not offered, because extensions do not load in an app's window.

If yours is not offered, add one that is, once: open the broker's page in your usual browser, sign in, go to **Settings > Add a passkey**, confirm with the passkey you have, and when asked where to keep the new one choose *Windows Hello* (in a password manager's pop-up, the option to use the device instead). From then on the app's window signs in with Windows Hello. See [Adding a passkey from the private page](../docs/MANUAL_AUTHENTICATION.md#adding-a-passkey-from-the-private-page).

## What this does and does not protect

- The broker's page is a **remote page in a view of its own, beside the app's own view in the same window, with no capability**: it cannot call anything in the app (a call from it is refused by name), and it cannot navigate away from the broker's address. It also has its own browser data folder, so it does not share an engine with the app's own view. The app's commands are each granted to the app's own view only, by the view's name and not the window's, because a grant to the window would reach the page too. All that the app's view learns from the page is its title and the path it moved to, and it uses them only to decide what to show; the NAS password, one-time code and sessions stay in the page.
- Showing two views in one window uses a Tauri feature that Tauri still calls unstable (`unstable` in `Cargo.toml`). `Cargo.lock` pins the version, and the app has been run against it on Windows 11; a Tauri update should be tested before it is taken.
- The app runs as **you**, like the AI tools you use. The broker is protected from them by running as a different account. The app does not change that, but it does mean a program that can **edit this app, its settings file or the start script** could make the app launch something else as the broker's account when you type that password. Keep this folder, and the broker's start script, somewhere an AI tool cannot write, and hover over the password label when in doubt.
- **Stop, and closing the app, are hard stops.** The broker cannot log its NAS sessions out when it is ended this way, so they linger on the NAS until its own timeout. Press **Disconnect all** on the dashboard first if that matters. (A graceful stop from the app is a known follow-up.)
- **Trusting the CA** is a change to your Windows account that outlives the app: see above for when it is safe and how to undo it.

- **Notifications need one entry in your registry.** Windows drops the notifications of an app it does not know, and an app without an installer is not known. At each start the app writes its name under `HKEY_CURRENT_USER\Software\Classes\AppUserModelId\local.synology-broker.desktop`; delete that key if you stop using the app. Whether they are shown is still up to Windows' own settings (*Settings > System > Notifications*, and Do not disturb).

## Not yet checked on the real broker

These need the broker's account, its certificate and your passkey, so they were exercised only against a stand-in:

- **The update by itself at the start**, as the broker's account. Its two lines are tested against real git repositories on Windows; what has not run is the whole flow under the real account, with its own Git and network access.
- **Trust certificate** against Windows' real store. The call is tested on a store that exists only in memory; pressing the button and answering Windows' dialog is yours.
- **The passkey inside the app's window** (above).
- Whether DSM accepts one verification code for several sign-ins in a row (if not, signing in several clients from the Clients table asks for the next code and carries on).
- **Before releasing, or taking a Tauri update (the version is pinned exactly, so security updates are taken on purpose, not by Dependabot):** with the broker running and Windows' passkey prompt open, press **Sign out** and confirm the app stays responsive; then start it again and confirm the page loads. Closing the page's view in that state froze the app once.
- **The one-window layout was exercised on a development machine** with a stand-in broker (this repository's real pages, a fake NAS) and a software passkey; the real broker, its certificate trust and your own passkey were not.

## Building

GitHub builds it: `.github/workflows/desktop-app.yml` tests and builds the app on a Windows runner for every change to `desktop/` on `main` (or by hand, *Actions > Desktop app > Run workflow*), and the run's **synology-broker** artifact holds the `.exe`, its SHA-256 and the commit it was built from. To build it yourself instead:

Needs Rust (`rustup`, stable MSVC), the Visual Studio *C++ build tools*, Node and git. From this folder:

```bash
npm install
npx tauri build --no-bundle      # synology-broker.exe in src-tauri/target/release/
node --test tests/view.test.js tests/release.test.js tests/passkey.test.js   # what the window shows; the release guard
cd src-tauri && cargo test       # config, alerts, launch and update lines, trust, levels
```

The build compiles in the commit it is made from (`git rev-parse HEAD`, or `BROKER_COMMIT` if that is set): that is the version **Update Broker** fetches, so make a release build from a commit that is on GitHub. If the repository is on a network share, set `CARGO_TARGET_DIR` to a local folder first: building on a share is slow and can fail.

A **debug** build (`npx tauri build --debug --no-bundle`) has two switches that a release build does not contain, for exercising the app end to end on a development machine: `SYNOLOGY_BROKER_DEV_RUN_AS_SELF` runs the start and update commands as your own account with no sign-in, and `SYNOLOGY_BROKER_DEV_ASSUME_TRUSTED` carries on as if Windows trusted a certificate that the `ca_file` verifies.

```
desktop/
  ui/         the window's own view (plain HTML, CSS and JS; no framework, no build step):
              view.js decides what to show for a status, app.js puts it on the page
  tests/      view.test.js, release.test.js and passkey.test.js (node --test; all run in CI)
  src-tauri/
    src/      main.rs (the window, close), commands.rs (including the broker page's view), launch.rs (CreateProcessWithLogonW,
              the update line), trust.rs (Windows' certificate store), monitor.rs (health,
              level and /attention), alerts.rs, tray.rs, config.rs, state.rs
    icons/    app icon and the three tray icons
```
