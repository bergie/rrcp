# Autostart: running RRCP as a persistent service

The guides in this directory run the daemons in the foreground of an interactive shell — the right shape for a first walkthrough, but a real node is one that comes back after you close the laptop lid. This guide wires `rrcpd` (and, where wanted, `rrcp-gateway` and `rrcp-sneakernet`) into the per-user service manager of your platform so it starts at login or boot, restarts if it crashes, and keeps its logs somewhere findable.

The scope is deliberately per-user, not system-wide: RRCP operates on user-owned spool directories and a personal Reticulum identity (`--spool`, `--identity`, the share owner key), so a per-user LaunchAgent or systemd user unit is the natural unit of deployment. A system-level daemon would run before login, fight over the RNS config directory, and force file-ownership questions that per-user services sidestep entirely.

Before enabling any service, walk through the relevant provisioning once ([file-sync.md](file-sync.md) for a sync node, [grant-sync.md](grant-sync.md) for a policy node): the service manager restarts a crashing daemon forever, so a missing `--identity` file or an unprovisioned `--salt` turns autostart into a crash loop. Everything below assumes the flags you pass are the ones that already work in the foreground.

Both service managers share one constraint worth stating up front: neither expands `~` in the command it runs. Every path in the examples is absolute — resolve yours once and put them in the unit.

## macOS: launchd LaunchAgent

A LaunchAgent is per-user: it loads when you log in, no root required, and `KeepAlive` gives you restart-on-crash with throttling. Create `~/Library/LaunchAgents/org.rrcp.rrcpd.plist` (the `Label` should match the filename):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.rrcp.rrcpd</string>

    <key>ProgramArguments</key>
    <array>
        <string>/Users/you/.local/pipx/venvs/rrcp/bin/rrcpd</string>
        <string>--spool</string><string>/Users/you/rrcp/spool</string>
        <string>--share</string><string>notes</string>
        <string>--share-root</string><string>/Users/you/notes</string>
        <string>--node</string><string>macbook</string>
        <string>--identity</string><string>/Users/you/rrcp/node.identity</string>
        <string>--owner-key</string><string>/Users/you/rrcp/owner.identity</string>
        <string>--salt</string><string>SALT_HEX</string>
        <string>--peer</string><string>PEER_DESTINATION_HASH</string>
        <string>--interval</string><string>15</string>
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>ThrottleInterval</key>
    <integer>10</integer>

    <key>StandardOutPath</key>
    <string>/Users/you/.local/state/rrcp/rrcpd.log</string>
    <key>StandardErrorPath</key>
    <string>/Users/you/.local/state/rrcp/rrcpd.err.log</string>
</dict>
</plist>
```

Notes on the shape:

- `ProgramArguments[0]` must point at the real `rrcpd` executable in whatever environment you installed the package into (pipx, uv tool, a venv). launchd runs no shell and has no `PATH`, so a bare `rrcpd` will not resolve. Find yours with `which rrcpd`.
- The `StandardOut`/`StandardError` paths are not optional in practice: a login-time daemon has no console, and without them the daemon's output vanishes. Create the directory first (`mkdir -p ~/.local/state/rrcp`).
- `ThrottleInterval` keeps launchd from hammering a misconfigured daemon; ten seconds means a crash loop costs you one restart per ten seconds instead of dozens. Startup ordering is self-healing the same way it is in the foreground guide — `rrcpd` retries unreachable peers every five seconds, so the agent starting before your RNS interfaces are up is harmless.

Then load it (modern launchctl syntax; `gui/$UID` is your login session):

```sh
mkdir -p ~/.local/state/rrcp
launchctl bootstrap gui/$UID ~/Library/LaunchAgents/org.rrcp.rrcpd.plist
launchctl enable gui/$UID/org.rrcp.rrcpd
launchctl kickstart -k gui/$UID/org.rrcp.rrcpd   # start (or restart) now, without waiting for next login
```

Verify with `launchctl print gui/$UID/org.rrcp.rrcpd` (look for `state = running`, the PID, and `last exit code`), then tail the log files. To stop and unload: `launchctl bootout gui/$UID/org.rrcp.rrcpd`.

If you also want the gateway to persist, duplicate the plist as `org.rrcp.gateway` with `rrcp-gateway` and its flags — one Label per service, one plist per file.

## Linux: systemd user units

The Linux counterpart is a systemd **user** unit. Create `~/.config/systemd/user/rrcpd.service`:

```ini
[Unit]
Description=RRCP sync node (rrcpd)
After=network-online.target

[Service]
ExecStart=/home/you/.local/pipx/venvs/rrcp/bin/rrcpd \
    --spool /home/you/rrcp/spool \
    --share notes --share-root /home/you/notes \
    --node laptop \
    --identity /home/you/rrcp/node.identity \
    --owner-key /home/you/rrcp/owner.identity \
    --salt SALT_HEX \
    --peer PEER_DESTINATION_HASH \
    --interval 15
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

`RestartSec=5` matches the daemon's own peer-retry cadence, so a restart after a network blip lands when the link is likely back. Enable and run:

```sh
systemctl --user daemon-reload
systemctl --user enable --now rrcpd
journalctl --user -u rrcpd -f
```

By default the unit stops when your last session ends. For a headless mesh node — a wall-plugged single-board computer, an always-on gateway box — enable lingering so the user manager (and with it `rrcpd`) runs from boot without anyone logging in:

```sh
sudo loginctl enable-linger you
```

Like on macOS, each daemon gets its own unit: copy the file as `rrcp-gateway.service` with the gateway's `ExecStart` and enable it separately.

## What not to autostart

Not everything should persist:

- **Sneakernet courier trips** are foreground commands by design — the stick is the bearer, and a `rrcp-sneakernet --mode load` you forgot about in a login service defeats the deliberate act of carrying it. Autostart the *node* the stick visits, not the trip itself ([sneakernet.md](sneakernet.md)).
- **Test and CI nodes** are typically born and killed inside a single test run; a service manager that resurrects them is a bug factory.
- **Content and mail gateways** do want persistence (they exist precisely to fetch proactively while clients sleep) — they are the model case for everything above, and for `enable-linger` on Linux specifically.

When a job does need to outlive a transient process without a service manager, the spool itself is the durability layer: an enqueued envelope survives the process dying, and custody holds it until the receiver confirms. Autostart is convenience for the common case; the spool's crash-safety is the actual guarantee.
