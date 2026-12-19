# Detour

[![test](https://github.com/GatoEVX4/detour/actions/workflows/test.yml/badge.svg)](https://github.com/GatoEVX4/detour/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)

Detour, your friendly Tor patch for [Session Desktop](https://getsession.org).

Detour patches your local Session install so that every connection Session makes goes through Tor's SOCKS proxy. It fails closed: if Tor is not running, Session stays offline instead of connecting directly.

> Unofficial. Not affiliated with the Session Technology Foundation or the Tor Project.

## Why

Session hides your IP address from the people you talk to by routing messages through its own onion network. The first node on that path, and the servers Session contacts at startup, still see your real IP address. With Detour they see a Tor exit node instead.

## What it does

- **Sends everything through Tor.** Requests from Session's Node.js code and from its Chromium windows all use the Tor SOCKS proxy, with hostnames resolved by Tor.
- **Fails closed.** Anything that tries to leave without the proxy is refused: direct TCP and TLS connections, UDP, DNS lookups and non-proxied WebRTC.
- **Only runs verified Session versions online.** Each Session release is checked before it is added to [`supported-versions.json`](supported-versions.json). Any other version opens locked and offline, and offers to install a verified version, remove the patch, or quit.
- **Handles Session updates.** Session's own updater is turned off, because it would replace the patched app. When a newer verified release exists, Detour offers to download it through Tor, verifies it, installs it and re-applies the patch.
- **Updates itself.** Detour checks for its own updates through Tor and only applies those that carry a valid Ed25519 signature. A failed update is rolled back.
- **Shows its state.** A purple onion next to Session's path indicator confirms that the proxy in use really is Tor. It is re-checked every few minutes.

## Requirements

- Session Desktop, installed from the Windows installer, a Linux `.deb` or `.rpm`, or the macOS app. AppImage builds are read-only and are not supported.
- [Node.js](https://nodejs.org) 18 or newer.
- Tor: the Tor service, Tor Browser, or a `tor` binary. If no Tor is running, Detour starts the `tor` binary it finds.

## Platform support

| System | Status |
| --- | --- |
| Windows | Tested |
| Linux (`.deb`, `.rpm`) | Experimental: implemented, not yet tested on a real install |
| macOS | Experimental: implemented, not yet tested on a real install |

On every system Detour keeps the original `app.asar` and `detour uninstall` puts it back. On macOS, patching also replaces the app's code signature with an ad hoc one, and uninstalling does not bring the original signature back: reinstall Session for that. If you try Detour on Linux or macOS, please [open an issue](https://github.com/GatoEVX4/detour/issues) with what happened, working or not.

## Install

Close Session, then:

```sh
git clone https://github.com/GatoEVX4/detour
cd detour
npm install -g .
detour install
```

On Linux, run `sudo detour install`, because Session lives in `/opt`.

From now on Session starts through Tor when you log in. To start it yourself, run `detour launch`.

Keep the cloned folder: the global command points to it, and that is where updates are applied.

## Usage

| Command | What it does |
| --- | --- |
| `detour install` | Patch Session and add the login item |
| `detour launch` | Start Session through Tor, re-applying the patch if Session changed |
| `detour status` | Show the state of Session, the patch and Tor |
| `detour uninstall` | Restore the original Session and remove the login item |

| Option | Meaning |
| --- | --- |
| `--session-dir DIR` | Session install directory, when it is not found automatically |
| `--socks HOST:PORT` | Tor SOCKS address. Default: `127.0.0.1:9050`, then `127.0.0.1:9150` |
| `--tor-path FILE` | `tor` binary to start when no Tor is running |
| `--no-update` | Do not update Detour automatically |

Always start Session with `detour launch` or through the login item. The launcher is what checks Tor, fetches the current list of verified versions and re-applies the patch after Session changes.

## How it works

1. **Check.** Before patching, the Session archive (`app.asar`) is scanned for anything the patch does not cover: direct sockets, unknown native modules, new network libraries, worker threads, or a changed network layer. If anything is found, the patch is refused.
2. **Patch.** The original `app.asar` is kept as `app.asar.orig`. A hook is added to Session's main process and to its windows. It replaces the connection step of Node's HTTP and HTTPS agents with a SOCKS5 connection to Tor, blocks every other way out, and points Chromium at the same proxy.
3. **Launch.** The launcher waits for Tor, confirms that the proxy is Tor, updates itself, re-applies the patch if needed, and starts Session.

Removing the patch restores `app.asar.orig` byte for byte.

## What it protects, and what it does not

Protected:

- Your IP address is hidden from Session's seed nodes, service nodes and file servers.
- If Tor stops, Session loses its connection. It does not fall back to a direct one.

Not protected:

- **Opening an unpatched Session.** If Session is replaced from outside Detour (a package manager upgrade, a manual reinstall) and you then open it from its own shortcut, it runs without the patch and connects directly. `detour launch` detects this and patches again; the shortcut does not.

Good to know:

- Detour itself contacts `check.torproject.org` (to confirm the proxy is Tor) and GitHub (for the list of verified versions, its own updates and Session installers). All of this goes through Tor.
- Voice and video calls may not work, because Tor does not carry UDP.
- The list of verified versions is fetched over HTTPS from this repository. It is not signed separately, unlike Detour updates.
- On Linux, Session packages are installed with `pkexec` and verified by the SHA-512 published with the release. On Windows and macOS the publisher's code signature is verified as well.

## Troubleshooting

Run `detour status` first. The launcher also writes a log:

| System | Log file |
| --- | --- |
| Windows | `%LOCALAPPDATA%\detour\launcher.log` |
| macOS | `~/Library/Application Support/detour/launcher.log` |
| Linux | `~/.local/state/detour/launcher.log` |

- **"Tor did not become ready in time."** Start Tor or Tor Browser, then run `detour launch`. Use `--socks` if Tor listens on another address.
- **Session opens locked.** Your Session version is not verified yet. Use the button in the dialog to install the latest verified version.
- **"no permission to modify ..."** Run `detour install` once from an administrator terminal (Windows) or with `sudo` (Linux). On macOS, allow your terminal under System Settings > Privacy & Security > App Management, then run it again.
- **Session failed the compatibility check.** This Session version changed in a way the patch does not cover. Wait for a Detour update. `--force` patches anyway and is unsafe.

## Uninstall

```sh
detour uninstall
npm uninstall -g detour
```

## Development

```sh
npm install
npm test
```

There are no runtime dependencies. The tests run a local SOCKS5 proxy and TLS server, so they need neither Tor nor Session.

### Releasing

Bump `version` in `package.json`, then:

```sh
node scripts/release.js
```

This packs the current tree into `dist/`, signs it with the release GPG key (GPG asks for the passphrase), checks the signature against the public key in `src/update.js`, and rewrites `update.json`. Attach the package to a GitHub release named `v<version>`, then commit and push `update.json`: installed copies update once they see it.

To verify a new Session version, run `detour install` against it (the compatibility check runs first), test it, and add it to `supported-versions.json`.

## Security

Updates are signed with the Detour release key, an Ed25519 GPG key with fingerprint `73C2 30FA 5E45 F859 CE1B  C324 6EC4 7229 01B9 B312`. Its public half is built into `src/update.js`, and an update signed by any other key is refused.

Please report vulnerabilities privately through the repository's **Security** tab ("Report a vulnerability"), not in a public issue.

## License

[GPL-3.0-or-later](LICENSE)
