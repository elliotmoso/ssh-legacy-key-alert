# ssh-legacy-key-alert

A desktop notification every time one of your **legacy SSH keys** is used, with
the server it was used on. macOS and Linux.

Moving to new SSH keys is easy; finding every server that still only accepts the
old one is not. Keep the old key working, install this, and let it tell you where
it is still needed:

> **Legacy SSH key in use**
> id_ed25519 (ssh-ed25519) → deploy@web1.example.com

## Why

In December 2026 the NSA asked operators to inventory, and move away from, elliptic
curves other than P-384 and P-521, including EdDSA. No practical break of Ed25519
or P-256 has been published, but replacing them is a sensible precaution, and RSA
keys under 3072 bits are overdue anyway. This tool helps with the migration; it
does not add any cryptography of its own.

By default these count as **legacy**: Ed25519, ECDSA P-256 and RSA under 3072 bits.
ECDSA P-384, P-521 and RSA of 3072 bits or more count as **new**.

## Install

macOS and Linux, on Apple Silicon/ARM64 and Intel/x86-64.

```sh
curl -fsSL https://raw.githubusercontent.com/elliotmoso/ssh-legacy-key-alert/main/install.sh | sh
```

The script downloads the latest release, checks its SHA-256 and runs
`ssh-legacy-key-alert install`, which:

1. finds your `id_*` keys in `~/.ssh` and sorts them into new and legacy;
2. copies itself to `~/.local/bin/ssh-legacy-key-alert`;
3. adds a login service (a LaunchAgent on macOS, a systemd user service on Linux)
   that loads your keys, new ones first, and starts the alert socket;
4. prints the two changes to make in `~/.ssh/config`. It never edits that file.

To choose the keys yourself:

```sh
curl -fsSL https://raw.githubusercontent.com/elliotmoso/ssh-legacy-key-alert/main/install.sh \
  | sh -s -- -new ~/.ssh/id_ecdsa_p384 -legacy ~/.ssh/id_ed25519,~/.ssh/id_rsa
```

Then edit `~/.ssh/config` as the installer says:

```
Host *
  IdentityFile ~/.ssh/id_ecdsa_p384
  IdentityAgent ~/.ssh/legacy-key-alert.sock
```

and **remove the `IdentityFile` lines of the legacy keys**. That step matters: ssh
signs with a key file by itself, without asking any agent, so the alert only sees
legacy keys that are offered through the agent. Since ssh tries the keys listed in
`IdentityFile` first, your new key is always offered before a legacy one, and an
alert means the server really did not accept the new key.

### Linux

- Only **standalone mode** is installed (see below): the system agent socket varies
  too much between setups to front it from a service.
- Keys are read directly by the agent. Keys with a passphrase are skipped at login;
  add them with `SSH_AUTH_SOCK=~/.ssh/legacy-key-alert.sock ssh-add <key>`.
- Notifications use `notify-send` (libnotify). Without it, for example on a server,
  uses are only logged.
- The log is `~/.local/state/ssh-legacy-key-alert/ssh-legacy-key-alert.log` and the
  service messages are in `journalctl --user -u ssh-legacy-key-alert`.
- On a server, `loginctl enable-linger $USER` keeps the service running without an
  open session.

## Use

```sh
ssh-legacy-key-alert status
```

```
Service: running
Socket:  /Users/you/.ssh/legacy-key-alert.sock (answering)
Keys in the agent:
  384 SHA256:… you@laptop (ECDSA)
  256 SHA256:… you@laptop (ED25519)
Legacy keys still in use (add your new key on these servers):
     12  id_ed25519 (ssh-ed25519)  deploy@web1.example.com
      3  id_ed25519 (ssh-ed25519)  root@db2.example.com (forwarded from bastion)
```

Every use is logged as one JSON line in `~/Library/Logs/ssh-legacy-key-alert.log`
(macOS) or `~/.local/state/ssh-legacy-key-alert/ssh-legacy-key-alert.log` (Linux).
The same use alerts at most once a minute (`-quiet`).

## Modes

| | Proxy (macOS default) | Standalone (`install -standalone`; always on Linux) |
|---|---|---|
| Who holds the keys | the macOS ssh-agent | this program, in memory |
| Who signs | the macOS ssh-agent | this program ([x/crypto/ssh/agent](https://pkg.go.dev/golang.org/x/crypto/ssh/agent)) |
| If the macOS agent restarts | keys are lost until the next login (or `launchctl kickstart`) | not affected |
| session-bind checks | done by the macOS agent | done by this program, as OpenSSH does |
| Post-quantum keys (ML-DSA-44 + Ed25519) | no | yes |

In both modes the keys are loaded at login with the macOS `ssh-add`, so keys with a
passphrase stored in the Keychain work. Switching mode is just running `install`
again, with or without `-standalone`.

## Post-quantum keys

In standalone mode the agent also holds **ML-DSA-44 + Ed25519** keys
(`ssh-mldsa44-ed25519`, OpenSSH 10.6 and later), thanks to
[`golang.org/x/crypto/ssh`](https://pkg.go.dev/golang.org/x/crypto/ssh) built with Go 1.27.

```sh
ssh-keygen -t mldsa44-ed25519          # OpenSSH 10.6+, e.g. Homebrew's
ssh-legacy-key-alert install -standalone
```

The installer finds the key and lists it first, so ssh offers it before your
other keys. The server needs OpenSSH 10.6 or later too. The ssh that ships with
macOS cannot read the key file: it prints a warning and moves on to the next key,
so use a newer client (for example `brew install openssh`) where you want it.
Post-quantum keys with a passphrase are not loaded at login: add them yourself with
`SSH_AUTH_SOCK=~/.ssh/legacy-key-alert.sock ssh-add <key>` (OpenSSH 10.6+).

## How it works

`ssh` talks to the alert socket. In proxy mode the program forwards every message
unchanged to the macOS agent, one connection per client; in standalone mode it
answers them itself. Either way it looks at two kinds of messages:

- **Signature requests.** When a legacy key signs, the use is logged and a
  notification is shown. Refused requests are ignored.
- **`session-bind@openssh.com`.** OpenSSH 8.9 and later tell the agent which server
  the connection is for, signed by that server's host key. With agent forwarding
  (`ssh -A`), each hop is reported, so the alert can say "forwarded from bastion".
  Names come from `~/.ssh/known_hosts`; hashed entries are shown as a host-key
  fingerprint. Binds whose signature does not verify are ignored, so a compromised
  server cannot invent a destination. Like OpenSSH's agent, a connection takes at
  most 16 binds and none after it is bound for authentication.

Also recognised: certificates of a legacy key, and file signatures such as git
commit signing ("signing for git").

The socket is only usable by your user (it is created with mode 0700 and every
client's user id is checked).

## Limitations

- Proxy mode is macOS only.
- Keys that ssh reads from files are invisible to the agent, hence the
  `~/.ssh/config` step above.
- In proxy mode, if the macOS ssh-agent restarts it forgets the keys. Run
  `launchctl kickstart -k gui/$(id -u)/io.github.elliotmoso.ssh-legacy-key-alert`
  to load them again, or use standalone mode.
- Standalone mode does not support FIDO security keys (`sk-*`).
- Clients older than OpenSSH 8.9 do not say which server they connect to: the
  alert shows "unknown server".
- Proxy mode cannot use post-quantum keys: the macOS ssh-agent cannot hold them.

## Uninstall

```sh
ssh-legacy-key-alert uninstall
```

Then remove the `IdentityAgent` line from `~/.ssh/config`.

## Build from source

Needs Go 1.27 or later (`go.mod` asks for it; older Go downloads it automatically).

```sh
go test -race ./...
go build -o ssh-legacy-key-alert ./cmd/ssh-legacy-key-alert
./ssh-legacy-key-alert install
```

Releases are built with `scripts/release.sh vX.Y.Z`.

## Project layout

```
cmd/ssh-legacy-key-alert/  entry point
internal/
  agentproto/   SSH agent protocol: framing, sign requests, session-bind, certificates
  sshkeys/      legacy/new classification, key discovery, the legacy key set
  knownhosts/   host key → server name, from ~/.ssh/known_hosts
  watch/        is this signature a legacy key? describe where it was used
  proxy/        proxy mode: forwards to the macOS agent
  standalone/   standalone mode: an agent of its own, with session-bind checks
  sockserve/    accepts connections and checks the client is the same user
  notify/       usage log and desktop notifications
  daemon/       socket set-up, loading keys, serving until stopped
  service/      install paths and the login service (LaunchAgent)
  cli/          install, status, uninstall and run commands
  testutil/     helpers shared by the tests (real keys via ssh-keygen, a fake agent)
```

Platform-specific code lives in `*_darwin.go` (LaunchAgent, `osascript`,
`LOCAL_PEERCRED`, the macOS `ssh-add`) and `*_linux.go` (systemd user service,
`notify-send`, `SO_PEERCRED`) files.

## License

MIT
