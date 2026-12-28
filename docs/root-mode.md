# tunlens root mode

Root mode replaces the `VpnService` tun pipeline with kernel-assisted direct
interception:

```
selected app ──TCP──► iptables -j REDIRECT ──► 127.0.0.1:1081 (transparent listener)
                                                    │ getsockopt(SO_ORIGINAL_DST)
                                                    ▼
                                              direct dial ──► real server
                                                    │
                                              relay + dissect ──► JSON events
```

No VPN consent dialog, no `VpnService`, no tun fd. Per-app scope is enforced by
an iptables `owner` match on the target app's UID. The Rust dissectors and the
JSON event schema are unchanged.

## Requirements and capabilities

- Root (`su -c id -u` returns `0`), typically Magisk/KernelSU or a userdebug
  image with `adb root`.
- `iptables` with the `nat` table, `OUTPUT` chain, `owner` match and `REDIRECT`
  target. Android 10+ ROMs normally ship iptables; some report `nft` under the
  same command.
- `dumpsys`, `cmd deviceidle`, `am`, `renice` and `pidof` for the optional
  persistence hardening steps (best effort; missing commands are logged).
- Android 8.0+ (API 28+). Android 14+ needs the `specialUse` foreground service
  type declared with `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`.
- Optional: `SYSTEM_ALERT_WINDOW` for overlay/popup, `POST_NOTIFICATIONS` for
  the visible notification, battery-optimization exemption for reliable Doze
  operation.

SELinux or a locked bootloader can block `su`/`iptables` on some ROMs; the app
checks both at startup and shows a blocking error instead of silently failing.

## CLI usage

```bash
cd rust
cargo test                                   # 20 passing, 1 root-gated ignored
cargo run -- transparent --listen 127.0.0.1:1081
cargo run -- transparent --listen 127.0.0.1:1081 --dns-listen 127.0.0.1:1053
```

The CLI prints one JSON event per line on stdout and diagnostics on stderr. It
shuts down when stdin closes. The Android app calls the same engine through
`NativeBridge.startTransparent(1081)` / `stopTransparent()` (and
`startTransparentDns(1053)` when DNS capture is enabled).

## Per-app iptables rules (TCP)

Resolve a package's UID:

```bash
APP_UID=$(stat -c %u /data/data/com.target.app)
# or: pm list packages -U | grep '^package:com.target.app'
```

Install the redirect for one UID:

```bash
iptables -t nat -A OUTPUT -m owner --uid-owner "$APP_UID" \
  -p tcp ! -d 127.0.0.1 -j REDIRECT --to-ports 1081
```

Remove it on stop:

```bash
iptables -t nat -D OUTPUT -m owner --uid-owner "$APP_UID" \
  -p tcp ! -d 127.0.0.1 -j REDIRECT --to-ports 1081
```

Notes:

- The kernel completes the TCP handshake for the redirected socket; the
  listener recovers the original destination with `SO_ORIGINAL_DST` and dials
  it directly.
- `! -d 127.0.0.1` keeps the listener's own loopback connections (and the
  optional DNS relay's local traffic) out of the redirect.
- Shared UIDs / work profiles can own several packages; the app installs one
  rule per distinct UID. tunlens excludes its own package from the picker.
- Rules are inserted in the `nat` `OUTPUT` chain. Other apps'/VPNs' rules may
  coexist; tunlens uses owner matching so it only sees the selected UIDs.

## REDIRECT vs TPROXY

`REDIRECT` is the default because it needs no policy routing and survives on
most Android kernels:

- `REDIRECT` rewrites the destination to loopback:1081 in `nat OUTPUT`; the
  original destination is available only through `SO_ORIGINAL_DST`.
- `TPROXY` (`-j TPROXY --on-port 1081 --tproxy-mark 1`) avoids NAT rewriting
  and needs `IP_TRANSPARENT` on the listener plus a policy route/`ip rule` for
  marked packets. It is the fallback if a kernel/network namespace does not
  provide `SO_ORIGINAL_DST`. tunlens currently implements the REDIRECT path.

## Optional DNS capture (UDP:53)

DNS capture is opt-in per capture (`DNS: on` in the app, or `--dns-listen` in
the CLI):

```bash
iptables -t nat -A OUTPUT -m owner --uid-owner "$APP_UID" \
  -p udp --dport 53 -j REDIRECT --to-ports 1053
```

The UDP listener sets `IP_RECVORIGDSTADDR`, reads `IP_ORIGDSTADDR` from the
`recvmsg` control message, emits a `dns query` event using the existing
dissector, relays the query to the original resolver, and sends the answer back
from the same socket. Without it, TLS SNI and HTTP `Host` still provide
hostnames for TCP flows. IPv6 and non-DNS UDP forwarding are out of scope for
v1.

## Teardown and stale-rule recovery

- On Stop, the app deletes the exact rules for every UID active at start, stops
  the native listener, removes the notification, and releases the wake lock.
- If the service is destroyed unexpectedly while capture is active, it removes
  the rules (so traffic is not black-holed to a dead listener) but leaves the
  persisted active flag and watchdog armed so the watchdog restarts it.
- On startup (before installing fresh rules), it lists
  `iptables -t nat -S OUTPUT` and deletes any rule whose target is
  `REDIRECT --to-ports 1081` or `1053`. This recovers from a crash or `kill -9`.
- Manual cleanup if needed:

```bash
iptables -t nat -S OUTPUT | grep -E 'REDIRECT --to-ports (1081|1053)'
# replay each matching "-A ..." line as "-D ...":
iptables -t nat -D OUTPUT ...   # copy the rule body from the listing
```

## Background persistence

The capture service is a plain `android.app.Service` with
`foregroundServiceType="specialUse"` and
`PROPERTY_SPECIAL_USE_FGS_SUBTYPE="traffic inspection"`. It calls
`startForeground` immediately in `onCreate`, returns `START_STICKY`, and uses a
separate special-use foreground service for the overlay.

- **Notification**: channel `tunlens_capture` (low importance, no sound or
  vibration), ongoing/non-dismissible, no timestamp, `onlyAlertOnce`. It shows
  live event count, event rate and active app count, with **Stop** and
  **Overlay** actions. Tapping opens the activity. It is removed on an explicit
  stop or when the service is destroyed; a startup failure replaces it with the
  dismissible error notification described below.
- **Wake lock**: `PARTIAL_WAKE_LOCK` tagged `tunlens:capture`, acquired at
  start with a 10-minute timeout, reacquired on event batches (throttled to at
  most once every 5 seconds) and by a 5-minute heartbeat even while idle,
  released on stop/destroy.
- **Failure reporting**: a startup failure (no root, missing iptables, port
  clash, iptables error) rolls back any installed rules/listener, stores the
  message in `CaptureState.lastError` / SharedPreferences for the activity, and
  leaves a dismissible notification describing the stop. The foreground
  notification is not left behind.
- **Battery optimization**: the first start asks once through
  `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (falling back to the system
  battery-optimization list). Root hardening also whitelists the package with
  `dumpsys deviceidle whitelist +dev.tunlens` and
  `cmd deviceidle whitelist +dev.tunlens`.
- **Watchdog**: a persisted JobScheduler job (15 min periodic) plus an
  `AlarmManager.setExactAndAllowWhileIdle` alarm (15 min; falls back to
  `setAndAllowWhileIdle` if exact alarms are denied). Both check
  `capture_active` in SharedPreferences and restart `CaptureForegroundService`
  through `ACTION_RESTART` if it is dead. After reboot, `BootReceiver` starts
  capture only when the user opted in to **Boot: on**; otherwise it clears the
  stale active flag because reboot cleared iptables.
- **Root hardening** on start (best effort, logged):
  - `am set-standby-bucket dev.tunlens active`
  - `dumpsys deviceidle whitelist +dev.tunlens`
  - `cmd deviceidle whitelist +dev.tunlens`
  - `renice -n -10 -p $(pidof dev.tunlens)` (reverted to `0` on stop)
- **Stale rules**: flushed on every capture start before fresh rules are
  installed.

## OEM autostart screens (best effort)

The app detects `Build.MANUFACTURER` and opens the first resolvable OEM screen
once on the first capture start. If none resolves it falls back to the app's
system details page. The exact activities vary by ROM version; if a screen is
missing, set the equivalent option manually.

| OEM | Package(s) tried | Typical screen |
|-----|------------------|----------------|
| Xiaomi / Redmi | `com.miui.securitycenter` | Autostart (`AutoStartManagementActivity`) or background config |
| Oppo / Realme / OnePlus | `com.coloros.safecenter`, `com.oplus.safecenter` | Startup manager / app list |
| Vivo / iQOO | `com.iqoo.secure`, `com.vivo.permissionmanager` | Autostart / background startup manager |
| Samsung | `com.samsung.android.lool`, `com.samsung.android.sm_cn` | Battery / background usage limits |
| Huawei / Honor | `com.huawei.systemmanager` | Startup manager / protected apps |

Manually allow tunlens to autostart and disable battery optimization for it on
these ROMs. The root watchdog and deviceidle whitelist cover cases where the
OEM ignores the user-facing toggle, but a user-initiated force-stop can still
suppress alarms/jobs until the app is opened again.

## Overlay, popup and live badge

All overlay windows use `TYPE_APPLICATION_OVERLAY` and require
`Settings.canDrawOverlays()`. The app sends the user to
`Settings.ACTION_MANAGE_OVERLAY_PERMISSION` (`package:dev.tunlens`) when the
permission is missing; capture works without it.

- **Overlay list**: draggable via the header; position is persisted in
  SharedPreferences and restored on start. The close button collapses the list
  while keeping the badge. Rendering is text-only; there are no edit or
  re-inject controls.
- **Live badge**: circular count in the top-right corner; tapping it expands or
  collapses the list. It shows `999+` above 999 events.
- **Popup**: a compact top-center window (220dp × 48dp) shown for 2 seconds on a
  new client `client_hello` or HTTP `request`, rate-limited to one popup every
  2 seconds. It is not touchable.
- The overlay is its own low-importance foreground service (own notification,
  `Hide overlay` action) and is independent of capture: it can stay open while
  capture is stopped and shows the recent event history held in memory.
- Boot auto-start is off by default (`Boot: off`); opt in from the activity.

## App walkthrough

1. Launch tunlens. Grant root when `su` prompts; the startup check also verifies
   `iptables`.
2. Tap **Choose apps**, select packages; each is stored with its resolved UID.
3. Optional: toggle **DNS: on**, **Boot: on**.
4. Tap **Start capture**. The foreground notification appears, iptables rules
   are installed, and the native listener binds `127.0.0.1:1081`.
5. Optional: tap **Overlay** after granting display-over-other-apps.
6. Tap **Stop** in the activity or notification to remove rules and stop the
   listener.

`VpnService` is no longer declared or used by the Android app. The legacy Rust
tun bridge and `startTun` JNI export remain compiled as a fallback for host
experiments; root mode is the default capture path.
