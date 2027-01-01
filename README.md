# AvaScanPorts

AvaScan for small headless Linux devices, such as the AMX Enzo (i.MX6Q, 32-bit
ARM, Debian 13). It is the AvaScan scanning engine and interface with a small
web server in place of the desktop window: you use it in a browser.

What it does is the same as the desktop AvaScan: it finds audio, video,
lighting, show control and timing devices (Dante, AES67, ST 2110, IPMX, SDVoE, NMOS, PTP,
Art-Net, sACN, PJLink, PosiStageNet, OSCQuery, Ableton Link, LLDP, SNMP, VLANs,
multicast, ...) and live streams (RTSP, RTMP, HLS, SRT, WebRTC, MPEG-TS), each
with a stream check and a test image to send. Scans list the streaming servers
they find with their streams, and check the streams you save, which are kept in
`/var/lib/avascan/streams.json`. They also list the SRT outputs of every vMix
(asked over its web interface on TCP 8088), SRT callers that get no answer, and
the sources OMT discovery servers know. It also has test servers and
clients (TCP, UDP, WebSocket, MQTT, HTTP, PJLink, iPerf3, TFTP, NTP, OSC,
Syslog, SNMP traps, Modbus, OPC UA), a DHCP server and a packet analyzer.

**Local Ports**, under Analysis, lists the ports in use on the device itself and
the service or program that has each one. A server that cannot start because its
port is taken names the one that has it.

**Changes** compares the network with a state you saved as known good, and lists
the devices that are new, missing or changed (address, MAC address, name, open
ports). A missing device also shows under Issues.

Networks are remembered over a restart, by subnet: the devices found in the last
30 days and the known good state, in `/var/lib/avascan/networks.json`. A scan
that was running continues by itself after a restart; its interface and options,
with the SNMP community, are in `scan.json` there, readable by the service only.

## Watching streams

Double-click a stream to open its check with the address filled in. **Preview**,
there or on the details of a stream, shows an HLS, SRT, MPEG-TS or WebRTC stream
or an NDI® source in a window over the page. The device fetches the stream and
hands it on without converting it, so the browser must be able to play it: H.264,
or H.265, VP9 and AV1 where the browser has them, with AAC or Opus sound. WebRTC
media goes straight from the server to the browser, which must reach it.

NDI shows the source's small preview picture without sound. It needs NDI's own
library on the device, which its licence keeps out of AvaScan: copy `libndi.so.6`
for the device's processor from the NDI SDK for Linux
([ndi.video](https://ndi.video)) to `/usr/local/lib`. NDI® is a registered
trademark of Vizrt NDI AB.

## Opening devices

**Web**, **SSH** and **VNC** buttons open a device from the computer you browse
with, which must reach the scanned network. A web page cannot see or start the
apps on that computer, so **Settings** offers what a page can do instead:

- **System Default**: a new tab for web interfaces; SSH and VNC links go to the
  app your system has registered for `ssh://` and `vnc://`.
- **Copy**: puts the address or the `ssh` command on the clipboard.
- **Other…**: a link of your own for apps or web clients that have one, with
  `{host}`, `{port}` and `{url}` filled in, such as
  `https://novnc.example/vnc.html?host={host}&port={port}`.

The choice is remembered per browser.

## Layout

| Path | What |
| --- | --- |
| `crates/avascan-core` | The scanning engine, unchanged from AvaScan |
| `ui/` | The AvaScan interface; `ui/web.js` talks to the web server |
| `avascan-web/` | The web server: serves `ui/` and runs the engine's commands (`POST /api/<command>`) |
| `linux/` | systemd unit and the installer/updater |
| `build-armv7.sh` | Builds the 32-bit ARM binary (armhf) into `dist/` |
| `build-arm64.sh` | Builds the 64-bit ARM binary (arm64) into `dist/` |

## Security

`avascan-web` has no login of its own. It listens on `127.0.0.1:8090` only and
must sit behind a reverse proxy that does the login and TLS. On the Enzo that is
the Enzo WebUI: AvaScan opens at `https://<device>:9090/apps/avascan/`, for
admins only. If the proxy sets a Content-Security-Policy, it needs `media-src
blob:` for the preview of streams. The service runs as the system user `avascan`
with just the network capabilities it needs (packet capture, ports below 1024).

## Install and update

On an ARM Debian 13 device, as root: 32-bit (armhf, e.g. the AMX Enzo) or
64-bit (arm64, e.g. a Raspberry Pi with Raspberry Pi OS 64-bit). The installer
picks the binary for the device.

```sh
curl -fsSL https://github.com/DHPKE/AvaScanPorts/releases/latest/download/install.sh | sh
```

Run it again to update: it installs only when the latest release is newer.
`install.sh --check` says whether an update is out, `install.sh --remove`
removes it. On the Enzo, use **Install** and **Update** under Apps in the
WebUI; they run this script.

Every push to `main` builds and tests the code (GitHub Actions) and publishes a
release with both binaries, the unit, the installer and `SHA256SUMS`. The
installer checks the checksums before it changes anything.

## Building

On Debian 13 amd64 with `gcc-arm-linux-gnueabihf` and the Rust target
`armv7-unknown-linux-gnueabihf` (armhf), or `gcc-aarch64-linux-gnu` and
`aarch64-unknown-linux-gnu` (arm64):

```sh
./build-armv7.sh        # -> dist/avascan-web-armv7
./build-arm64.sh        # -> dist/avascan-web-arm64
cargo test --workspace  # on the build machine (needs libpcap-dev)
```

Debian 13 armhf uses a 64-bit `time_t`; Rust's `libc` crate still uses the
32-bit layout on this target, which breaks libpcap's packet headers. The build
script therefore compiles libpcap itself with the 32-bit layout and links it
statically, so the device needs no libpcap package. The arm64 build links
libpcap statically too; there both use a 64-bit `time_t`.

For a local look at the interface with sample data, serve `ui/` with any web
server and open `index.html`.

## Keeping up with AvaScan

`crates/avascan-core` and `ui/` come from AvaScan (commit `bfeb763`). To take
newer AvaScan changes, copy those two folders over again and keep the two
port-specific changes in `ui/`: the file `web.js` and the backend choice at
the top of `app.js`.
