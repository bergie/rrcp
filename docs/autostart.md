# Autostart: RRCP as a persistent service

The guides in this directory run the daemons in the foreground of an interactive shell. That shape suits a first walkthrough. A real node comes back after you close the laptop lid. This guide wires `rrcpd` into the per-user service manager of your platform. It also covers `rrcp-gateway` and `rrcp-sneakernet` where you want them. The service starts at login or boot. It restarts after a crash. It keeps its logs somewhere findable.

The scope is deliberately per-user, not system-wide. RRCP operates on user-owned spool directories and a personal RNS identity (`--spool`, `--identity`, the share owner key). A per-user LaunchAgent or systemd user unit is the natural unit of deployment. A system-level daemon runs before login. It fights over the RNS config directory. It raises file-ownership questions that per-user services avoid.

Walk through the relevant provisioning once before you enable any service. Use [file-sync.md](file-sync.md) for a sync node and [grant-sync.md](grant-sync.md) for a policy node. The service manager restarts a crashing daemon forever. A missing `--identity` file or an unprovisioned `--salt` turns autostart into a crash loop. Everything below assumes the flags you pass already work in the foreground.

Both service managers share one constraint. Neither expands `~` in the command it runs. Every path in the examples is absolute. Resolve your paths once and put them in the unit.

## macOS: launchd LaunchAgent

A LaunchAgent is per-user. It loads when you log in, and you need no root. `KeepAlive` restarts a crashed daemon with throttling. Create `~/Library/LaunchAgents/org.rrcp.rrcpd.plist`. Set the `Label` to match the filename:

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
- The `StandardOut` and `StandardError` paths are not optional in practice. A login-time daemon has no console. Without them the output of the daemon vanishes. Create the directory first (`mkdir -p ~/.local/state/rrcp`).
- `ThrottleInterval` protects a misconfigured daemon from rapid restarts. Ten seconds mean a crash loop costs one restart per ten seconds, not dozens. Startup ordering is self-healing, as in the foreground guide. `rrcpd` retries unreachable peers every five seconds. The agent can start before your RNS interfaces come up.

Then load it. Modern `launchctl` syntax uses `gui/$UID` for your login session:

```sh
mkdir -p ~/.local/state/rrcp
launchctl bootstrap gui/$UID ~/Library/LaunchAgents/org.rrcp.rrcpd.plist
launchctl enable gui/$UID/org.rrcp.rrcpd
launchctl kickstart -k gui/$UID/org.rrcp.rrcpd   # start (or restart) now, without waiting for next login
```

Verify with `launchctl print gui/$UID/org.rrcp.rrcpd`. Look for `state = running`, the PID, and `last exit code`. Then tail the log files. To stop and unload: `launchctl bootout gui/$UID/org.rrcp.rrcpd`.

If you also want the gateway to persist, duplicate the plist as `org.rrcp.gateway` with `rrcp-gateway` and its flags. Use one Label per service and one plist per file.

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

`RestartSec=5` matches the peer-retry cadence of the daemon. A restart after a network blip then lands when the link is likely back. Enable and run:

```sh
systemctl --user daemon-reload
systemctl --user enable --now rrcpd
journalctl --user -u rrcpd -f
```

By default the unit stops when your last session ends. A headless mesh node (for example a wall-plugged single-board computer or an always-on gateway box) needs lingering. Enable it so the user manager and `rrcpd` run from boot without anyone logging in:

```sh
sudo loginctl enable-linger you
```

As on macOS, each daemon gets its own unit. Copy the file as `rrcp-gateway.service` with the gateway's `ExecStart`. Enable it separately.

## What not to autostart

Not everything belongs in a service manager:

- **Sneakernet courier trips** are foreground commands by design. The stick is the bearer. A forgotten `rrcp-sneakernet --mode load` in a login service defeats the deliberate act of carrying it. Autostart the node that the stick visits, not the trip itself ([sneakernet.md](sneakernet.md)).
- **Test and CI nodes** live and die inside a single test run. A service manager that resurrects them is a bug factory.
- **Content and mail gateways** need persistence. They exist to fetch proactively while clients sleep. They are the model case for everything above and for `enable-linger` on Linux.

A job can outlive a transient process without a service manager. The spool itself is the durability layer. An enqueued envelope survives the death of the process. Custody holds it until the receiver confirms. Autostart is convenience for the common case. The crash-safe spool is the actual guarantee.
