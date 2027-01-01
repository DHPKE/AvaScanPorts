// Sample data so the interface can be previewed in a plain browser
// (open ui/index.html through any static web server). Not used by the app.

/** Tables whose rows can have links. */
const OPENS = ["hosts", "services", "dhcp-network"];

const t = (id, title, columns, rows) => ({
  id,
  title,
  columns,
  opens: OPENS.includes(id),
  rows: rows.map(([cells, highlight = false, links = []], i) => ({ key: `${id}-${i}`, cells, highlight, links })),
});

const web = (ip, port = 80) => ({ label: "Open Web Interface", url: `http://${ip}:${port}` });
const ssh = (ip) => ({ label: "Open SSH Terminal", url: `ssh://${ip}:22` });
const vnc = (ip) => ({ label: "Open VNC Connection", url: `vnc://${ip}:5900` });

const MEDIA_STREAM_COLUMNS = ["Stream", "Status", "Content", "Format", "Source", "Destination", "Port", "Reference Clock", "Protection", "Rate", "Found Via", "Last Seen"];
const STREAM_COLUMNS = ["Protocol", "Status", "Server Address", "Client Address", "Stream", "Details", "Rate", "Last Seen"];
const STREAMS = [
  [["RTSP", "Online", "192.168.10.60:554", "", "rtsp://192.168.10.60/stream2", "H264 video", "4.02 Mb/s", "12s"]],
  [["SRT", "Offline", "192.168.10.70:8890", "", "srt://192.168.10.70:8890?streamid=read:backup", "Rejected: stream not found", "", ""]],
  [["SRT", "Sender", "192.168.10.91", "", "vMix Output 1", "Mix 1, SRT is on, also OMT, vMix Pro 30.0.0.44", "", "4s"]],
  [["SRT", "Calling", "192.168.10.20:8891", "192.168.10.92", "", "Nobody answers this caller", "", "1s"]],
  [["RTMP", "Server", "192.168.10.70:1935", "", "", "", "", "1m"]],
  [["HLS", "Found", "192.168.10.70:8080", "", "http://192.168.10.70:8080/live/encoder/index.m3u8", "1920x1080 · avc1.4d402a,mp4a.40.2", "", "1m"]],
  [["RTSP", "In traffic", "192.168.10.60:554", "192.168.10.21:51512", "rtsp://192.168.10.60/stream1", "H264 video, AAC/48000/2 audio", "8.12 Mb/s", "0s"]],
  [["RTMP", "In traffic", "192.168.10.70:1935", "192.168.10.91:50210", "rtmp://192.168.10.70/live", "Publishing", "6.03 Mb/s", "0s"]],
  [["HLS", "In traffic", "192.168.10.70:8080", "192.168.10.33", "http://192.168.10.70:8080/show/index.m3u8", "", "4.40 Mb/s", "2s"]],
  [["SRT", "In traffic", "192.168.10.70:8890", "192.168.10.92:42817", "srt://192.168.10.70:8890?streamid=read:show", "120 ms latency, AES-128", "10.21 Mb/s", "0s"]],
  [["WebRTC", "In traffic", "192.168.10.70:8189", "192.168.10.34:60122", "", "", "2.51 Mb/s", "0s"]],
  [["MPEG-TS", "In traffic", "192.168.10.71:40212", "239.1.1.1:5000", "udp://239.1.1.1:5000", "H264 video, AAC audio", "6.20 Mb/s", "0s"]],
];

const VENDORS = [
  ["vendor-qsys", "Q-SYS Q-LAN", [[["Core-110f", "192.168.10.70", "core", "192.168.10.70", "1s"]]]],
  ["vendor-avdecc", "AVDECC (AVB / Milan)", [[["", "00:1b:92:ff:fe:01:02:03", "Model 00:1b:92:00:00:00:01:02", "", "2s"]]]],
  ["vendor-hiqnet", "HiQnet (Harman)", []],
  ["vendor-livewire", "Livewire+ (Axia)", []],
  ["vendor-kinet", "KiNET (Color Kinetics)", []],
  ["vendor-prodjlink", "Pro DJ Link", []],
  ["vendor-tcnet", "TCNet", []],
  ["vendor-crestron", "Crestron CIP", []],
  ["vendor-amx", "AMX ICSP", []],
  ["vendor-shure", "Shure Control", [[["ULXD4Q-RX1.local", "192.168.10.40", "", "192.168.10.40", "2m"]]]],
  ["vendor-bose", "Bose ControlSpace", []],
  ["vendor-dlive", "Allen & Heath dLive", []],
  ["vendor-yamaha", "Yamaha RCP", []],
  ["vendor-watchout", "WATCHOUT", [[["watchout-prod", "192.168.10.92", "", "192.168.10.92", "1m"]]]],
  ["vendor-qlab", "QLab", []],
  ["vendor-streamdeck", "Stream Deck Network Dock", []],
];

const SNAPSHOT = {
  scanning: true,
  interface: { name: "en0", label: "en0 — 192.168.10.21/24", ipv4: "192.168.10.21", prefix: 24, mac: null },
  elapsedSecs: 754,
  captureStatus: "Capturing",
  dhcp: null,
  dhcpServers: ["192.168.10.1"],
  knownGood: { network: "192.168.10.0/24", saved: 1798650000, devices: 11 },
  tables: [
    t("issues", "Issues", ["Severity", "Problem", "Subject", "Details", "What to Do", "Since"], [
      [["Error", "IP address conflict", "192.168.10.40", "Answered by 00:0e:dd:61:7f:02, 00:0e:dd:61:7f:9a (or the device was replaced)", "Find both devices by MAC address and give one of them another address", "2m ago"], true],
      [["Warning", "No IGMP querier", "Network", "Multicast flows but no IGMP query was seen for 12m: snooping switches may flood or drop streams", "Turn on the IGMP querier on one switch of this VLAN", "10m ago"]],
      [["Warning", "Waiting for DHCP", "DIO-2-Rack (00:1d:c1:9f:00:12)", "No DHCP server answers this device", "Check the DHCP server and the port's VLAN, or give the device a fixed address", "4s ago"]],
      [["Info", "Spanning tree root", "32768 · 00:1b:21:aa:00:01", "Root bridge of this segment", "", "12m ago"]],
    ]),
    t("changes", "Changes", ["Change", "IP Address", "Name", "MAC Address", "Details", "Since"], [
      [["Changed", "192.168.10.70", "Core-110f", "00:60:74:01:22:33", "Newly open: Q-SYS QRC 1710", "8m ago"]],
      [["Missing", "192.168.10.80", "grandMA3-node", "00:50:c2:aa:01:80", "", "5m ago"], true],
      [["New", "192.168.10.120", "iPhone or iPad", "3e:60:c6:20:18:5d", "", "2m ago"]],
    ]),
    t("hosts", "Devices", ["IP Address", "MAC Address", "Manufacturer", "Name", "Status", "Services", "Found Via", "Known As", "Last Seen"], [
      [["192.168.10.1", "a4:91:b1:20:11:01", "Cisco Systems, Inc", "core-sw01", "Online", "SSH 22, HTTP 80, HTTPS 443", "ARP, LLDP, Port scan, SNMP", "core-sw01 (LLDP, SNMP)", "2s"], false, [web("192.168.10.1"), ssh("192.168.10.1")]],
      [["192.168.10.31", "00:1d:c1:4a:0b:21", "Audinate Pty L", "Stagebox-A", "Online", "HTTP 80", "Dante, PTP, mDNS", "Stagebox-A (mDNS, Dante)", "1s"], false, [web("192.168.10.31")]],
      [["192.168.10.32", "00:1d:c1:4a:0b:22", "Audinate Pty L", "Stagebox-B", "Online", "HTTP 80", "Dante, mDNS", "Stagebox-B (mDNS, Dante)", "1s"], false, [web("192.168.10.32")]],
      [["192.168.10.40", "00:0e:dd:61:7f:02", "Shure Inc", "ULXD4Q-RX1", "Online", "HTTP 80, Shure Control 2202", "Dante, mDNS, Shure Control", "ULXD4Q-RX1 (mDNS, DHCP, Dante)", "3s"], false, [web("192.168.10.40")]],
      [["192.168.10.55", "f0:ad:4e:10:aa:05", "Meinberg", "gm-meinberg", "Online", "SSH 22, NTP 123, HTTPS 443", "PTP, SAP", "gm-meinberg (DNS)", "1s"], false, [{ label: "Open Web Interface", url: "https://192.168.10.55:443" }, ssh("192.168.10.55")]],
      [["192.168.10.70", "00:60:74:01:22:33", "QSC AG", "Core-110f", "Online", "HTTP 80, Q-SYS QRC 1710", "Q-SYS Discovery, Port scan", "Core-110f (Q-SYS)", "1s"], false, [web("192.168.10.70")]],
      [["192.168.10.80", "00:50:c2:aa:01:80", "MA Lighting", "grandMA3-node", "Offline", "", "Art-Net, sACN", "grandMA3-node (Art-Net, sACN)", "6m"]],
      [["192.168.10.91", "3c:ec:ef:12:44:9b", "Super Micro Computer, Inc.", "VMIX-PC", "Online", "SSH 22, VNC 5900, HTTP 8000", "NDI, NetBIOS, Port scan", "VMIX-PC (NetBIOS, NDI)", "1s"], false, [web("192.168.10.91", 8000), ssh("192.168.10.91"), vnc("192.168.10.91")]],
      [["192.168.10.93", "9c:8e:cd:20:41:7a", "Amcrest Technologies", "Lobby Display", "Online", "HTTP 80", "ARP, UPnP", "Lobby Display (UPnP)", "2s"], false, [web("192.168.10.93")]],
      [["192.168.10.120", "3e:60:c6:20:18:5d", "Private MAC address", "iPhone or iPad", "Online", "Apple Mobile Sync 62078", "ARP, Port scan", "iPhone or iPad (Model)", "5s"]],
      [["169.254.12.7", "00:1d:c1:9f:00:12", "Audinate Pty L", "Audinate device", "Online", "", "Link-local", "", "4s"]],
    ]),
    t("services", "Services & Ports", ["IP Address", "Name", "Port", "Service", "Details", "Last Seen"], [
      [["192.168.10.1", "core-sw01", "22", "SSH", "SSH-2.0-Cisco-1.25", "2m"], false, [ssh("192.168.10.1")]],
      [["192.168.10.1", "core-sw01", "80", "HTTP", "Cisco Web UI — HTTP 302", "2m"], false, [web("192.168.10.1")]],
      [["192.168.10.31", "Stagebox-A", "80", "HTTP", "DIO-32 Device Manager — lighttpd — HTTP 200", "2m"], false, [web("192.168.10.31")]],
      [["192.168.10.40", "ULXD4Q-RX1", "2202", "Shure Control", "", "2m"]],
      [["192.168.10.55", "gm-meinberg", "123", "NTP", "Stratum 1, reference GPS", "2m"]],
      [["192.168.10.70", "Core-110f", "1710", "Q-SYS QRC", "", "2m"]],
      [["192.168.10.91", "VMIX-PC", "8000", "HTTP", "vMix Web Controller — HTTP 200", "2m"], false, [web("192.168.10.91", 8000)]],
      [["192.168.10.91", "VMIX-PC", "5900", "VNC", "", "2m"], false, [vnc("192.168.10.91")]],
      [["192.168.10.91", "VMIX-PC", "22", "SSH", "SSH-2.0-OpenSSH_for_Windows_9.5", "2m"], false, [ssh("192.168.10.91")]],
    ]),
    t("ndi", "NDI", ["Source", "Machine", "IP Address", "Port", "Last Seen"], [
      [["Camera 1", "PTZ-CAM-01", "192.168.10.90", "5961", "3s"]],
      [["Program", "VMIX-PC", "192.168.10.91", "5962", "3s"]],
    ]),
    t("dhcp", "DHCP", ["MAC Address", "Hostname", "Vendor Class", "State", "Address", "DHCP Server", "Last Message", "Last Seen"], [
      [["00:1d:c1:9f:00:12", "DIO-2-Rack", "", "Waiting", "", "", "Discover", "4s"], true],
      [["00:0e:dd:61:7f:02", "ULXD4Q-RX1", "Shure", "Leased", "192.168.10.40", "192.168.10.1", "Ack", "12m"]],
    ]),
    t("dhcp-network", "Devices on This Network", ["IP Address", "MAC Address", "Name", "DHCP", "Found Via", "Last Seen"], [
      [["192.168.10.1", "a4:91:b1:20:11:01", "core-sw01", "", "ARP, LLDP, Port scan, SNMP", "2s"], false, [web("192.168.10.1"), ssh("192.168.10.1")]],
      [["192.168.10.31", "00:1d:c1:4a:0b:21", "Stagebox-A", "", "Dante, PTP, mDNS", "1s"], false, [web("192.168.10.31")]],
      [["192.168.10.40", "00:0e:dd:61:7f:02", "ULXD4Q-RX1", "Leased", "DHCP, Dante, mDNS, Shure Control", "3s"], false, [web("192.168.10.40")]],
      [["192.168.10.70", "00:60:74:01:22:33", "Core-110f", "", "Q-SYS Discovery, Port scan", "1s"], false, [web("192.168.10.70")]],
      [["", "00:1d:c1:9f:00:12", "DIO-2-Rack", "Waiting", "DHCP", "4s"], true],
    ]),
    t("dante", "Dante", ["Device", "IP Address", "Manufacturer", "Model", "Channels", "Services"], [
      [["Stagebox-A", "192.168.10.31", "Audinate", "DIO-32", "32", "arc, chan, cmc, dbc"]],
      [["Stagebox-B", "192.168.10.32", "Audinate", "DIO-32", "32", "arc, chan, cmc, dbc"]],
      [["ULXD4Q-RX1", "192.168.10.40", "Shure", "ULXD4Q", "4", "arc, chan, cmc"]],
    ]),
    t("nmos", "NMOS", ["Label", "Role", "Address", "API", "Node ID", "Devices", "Senders", "Receivers", "Status"], [
      [["Registry", "Registry", "192.168.10.60:8235", "v1.3", "", "", "", "", "Reachable"]],
      [["Gateway 2110", "Node", "192.168.10.61:80", "v1.3", "5d1c3a0e-6f6b-4e1b-9c3a-0b7d1c2e3f40", "1", "8", "8", "Reachable"]],
    ]),
    t("streams", "AES67 / SAP", ["Session", "Source", "Multicast", "Port", "Format", "Packet Time", "PTP Reference", "Last Seen"], [
      [["Stage Box 1 : 32", "192.168.10.31", "239.69.10.31", "5004", "L24 48000 Hz × 8", "1 ms", "IEEE1588-2008:00-1D-C1-FF-FE-4A-0B-21:0", "4s"]],
      [["Playout Main", "192.168.10.55", "239.69.10.55", "5004", "L24 48000 Hz × 2", "1 ms", "IEEE1588-2008:F0-AD-4E-FF-FE-10-AA-05:0", "7s"]],
    ]),
    t("st2110", "ST 2110 Streams", MEDIA_STREAM_COLUMNS, [
      [["Gateway 2110 Video 1", "In traffic", "ST 2110-20 video", "1920×1080p50.00 YCbCr-4:2:2 10 bit", "192.168.10.61", "239.100.1.1, 239.200.1.1", "20000", "IEEE1588-2008:F0-AD-4E-FF-FE-10-AA-05:127", "", "2.18 Gb/s", "NMOS, Traffic", "0s"]],
      [["Gateway 2110 Audio 1", "Active", "AES67 / ST 2110-30 audio", "L24 48000 Hz × 8", "192.168.10.61", "239.100.2.1", "20000", "IEEE1588-2008:F0-AD-4E-FF-FE-10-AA-05:127", "", "", "NMOS", "12s"]],
      [["Gateway 2110 Data 1", "Idle", "ST 2110-40 ancillary data", "smpte291", "192.168.10.61", "239.100.3.1", "20000", "IEEE1588-2008:F0-AD-4E-FF-FE-10-AA-05:127", "", "", "NMOS", "12s"]],
      [["", "In traffic", "Video, likely ST 2110-20", "", "192.168.10.95", "239.100.1.9", "20000", "", "", "1.34 Gb/s", "Traffic", "0s"]],
    ]),
    t("ipmx", "IPMX Streams", MEDIA_STREAM_COLUMNS, [
      [["Lectern HDMI", "Active", "ST 2110-22 JPEG XS video", "3840×2160p59.94 YCbCr-4:2:2 10 bit", "192.168.10.96", "239.20.0.1", "10000", "localmac=00-20-FC-32-2F-40", "HDCP", "", "NMOS", "8s"]],
    ]),
    t("sdvoe", "SDVoE Devices", ["Device", "Role", "IP Address", "MAC Address", "Status", "Sends", "Chipset", "Firmware", "Found Via", "Last Seen"], [
      [["", "Server", "192.168.10.110", "00:1e:c0:11:20:01", "", "", "", "", "SDVoE API", "40s"]],
      [["Stage camera", "Encoder", "192.168.10.111", "00:1e:c0:f0:36:68", "Active", "HDMI 224.1.1.9, HDMI_AUDIO 224.1.1.10", "AVP2000", "2.3.0.1", "Announcement, SDVoE API", "2s"]],
      [["Foyer screen", "Decoder", "192.168.10.112", "00:1e:c0:f0:4d:9c", "Active", "", "AVP2000", "2.3.0.1", "Announcement, SDVoE API", "3s"]],
    ]),
    t("ptp", "PTP Clocks", ["Version", "Domain", "Clock ID", "IP Address", "State", "Priority 1", "Class", "Accuracy", "Priority 2", "Grandmaster", "Steps", "Time Source", "Sync", "Last Seen"], [
      [["PTPv2", "0", "f0:ad:4e:ff:fe:10:aa:05", "192.168.10.55", "Grandmaster", "100", "6", "100 ns", "128", "f0:ad:4e:ff:fe:10:aa:05", "0", "GNSS", "125 ms", "0s"], true],
      [["PTPv2", "0", "00:1d:c1:ff:fe:4a:0b:21", "192.168.10.31", "Master (passive)", "128", "248", "Unknown", "128", "00:1d:c1:ff:fe:4a:0b:21", "0", "Oscillator", "", "1s"]],
      [["PTPv1", "0", "00:1d:c1:4a:0b:21", "192.168.10.31", "Grandmaster", "128", "4", "", "", "00:1d:c1:4a:0b:21", "0", "", "250 ms", "0s"], true],
      [["PTPv2", "0", "00:0e:dd:ff:fe:61:7f:02", "192.168.10.40", "Slave", "", "", "", "", "", "", "", "", "1s"]],
    ]),
    t("artnet", "Art-Net", ["Short Name", "Long Name", "IP Address", "MAC Address", "Universes", "Firmware", "ESTA", "Last Seen"], [
      [["MA Node 1", "grandMA3 node 4 Port", "192.168.10.80", "00:50:c2:aa:01:80", "0, 1, 2, 3", "0x0104", "0x414d", "2s"]],
    ]),
    t("sacn", "sACN", ["Source", "IP Address", "CID", "Universes", "Priority", "Last Seen"], [
      [["grandMA3 onPC", "192.168.10.80", "6f3c1e10-0a3b-4c2d-9e8f-1a2b3c4d5e6f", "1, 2, 3, 4", "100", "0s"]],
    ]),
    t("universes", "DMX Universes", ["Protocol", "Universe", "Source", "Packets", "Rate"], [
      [["sACN", "1", "192.168.10.80", "17,223", "102.4 kb/s"]],
      [["Art-Net", "0", "192.168.10.80", "16,980", "98.1 kb/s"]],
    ]),
    t("stream-omt", "OMT Sources", ["Source", "Machine", "IP Address", "Port", "Last Seen"], [
      [["Stage camera", "VMIX-PC", "192.168.10.91", "6400", "3s"]],
    ]),
    t("live-streams", "Live Streams", STREAM_COLUMNS, STREAMS),
    ...["RTSP", "RTMP", "HLS", "SRT", "WebRTC", "MPEG-TS"].map((name) =>
      t(`stream-${name.toLowerCase()}`, `${name} Streams`, STREAM_COLUMNS, STREAMS.filter(([cells]) => cells[0] === name)),
    ),
    t("projectors", "Projectors", ["Name", "IP Address", "Manufacturer", "Model", "Power", "Input", "Lamp Hours", "Faults", "Status", "PJLink Class", "Firmware", "Last Asked"], [
      [["Screen left", "192.168.10.101", "Epson", "EB-L1505U", "On", "Digital 1", "1200 h", "None", "Reachable", "2", "1.04", "12s"]],
      [["Screen right", "192.168.10.102", "Panasonic", "PT-RZ120", "Standby", "", "860 h", "Filter warning", "Reachable", "1", "", "12s"]],
      [["", "192.168.10.103", "", "", "", "", "", "", "Password required", "", "", "12s"]],
    ]),
    t("psn", "PosiStageNet", ["Tracker", "Number", "IP Address", "System", "Position", "Last Seen"], [
      [["Singer", "1", "192.168.10.110", "Stage left", "1.52, 0.00, -2.10 m", "0s"]],
      [["Drum riser", "2", "192.168.10.110", "Stage left", "-3.00, 0.40, 1.25 m", "0s"]],
    ]),
    t("oscquery", "OSCQuery", ["Name", "IP Address", "Port", "OSC Port", "Transport", "OSC Methods", "Extensions", "Status", "Last Seen"], [
      [["MadMapper", "192.168.10.91", "8010", "8010", "UDP", "412", "ACCESS, LISTEN, RANGE, VALUE", "Reachable", "4s"]],
    ]),
    t("ableton-link", "Ableton Link", ["IP Address", "Peer ID", "Session ID", "Tempo", "Transport", "Last Seen"], [
      [["192.168.10.5", "4b:3e:61:22:5a:70:41:33", "4b:3e:61:22:5a:70:41:33", "125.00 BPM", "Playing", "1s"]],
      [["192.168.10.91", "52:6f:2d:33:48:21:7a:44", "4b:3e:61:22:5a:70:41:33", "125.00 BPM", "Playing", "1s"]],
    ]),
    t("clx", "CLX Decks", ["Deck", "IP Address", "Title", "Artist", "Tempo", "Position", "Length", "Last Seen"], [
      [["1", "192.168.10.120", "Opening", "House Band", "125.00 BPM", "1:42", "5:10", "0s"]],
    ]),
    t("mdns", "mDNS Services", ["Instance", "Service", "Host", "Address", "Port", "TXT"], [
      [["Stagebox-A", "_netaudio-arc._udp", "Stagebox-A.local", "192.168.10.31", "4440", "arcp_vers=2.7.41 router_info=Brooklyn_II"]],
      [["Gateway 2110", "_nmos-node._tcp", "gw2110.local", "192.168.10.61", "80", "api_proto=http api_ver=v1.3"]],
      [["Stagebox-A", "_netaudio-cmc._udp", "Stagebox-A.local", "192.168.10.31", "8800", "id=001dc1fffe5a0b31"]],
      [["Stagebox-A", "_netaudio-dbc._udp", "Stagebox-A.local", "192.168.10.31", "4455", ""]],
      [["Stagebox-A", "_http._tcp", "Stagebox-A.local", "192.168.10.31", "80", "path=/"]],
      [["Gateway 2110", "_http._tcp", "gw2110.local", "192.168.10.61", "80", ""]],
      [["FOH Mac", "_ssh._tcp", "foh-mac.local", "192.168.10.5", "22", ""]],
    ]),
    t("lldp", "LLDP Neighbors", ["System Name", "Chassis ID", "Port", "Port Description", "Mgmt Address", "Capabilities", "Native VLAN", "VLANs", "Description"], [
      [["core-sw01", "a4:91:b1:20:11:00", "Gi1/0/12", "AV Rack 2", "192.168.10.1", "Bridge, Router", "10", "10 Dante, 20 Lighting, 30 Control", "Cisco IOS Software, C9300"]],
    ]),
    t("snmp", "SNMP Agents", ["IP Address", "sysName", "sysDescr", "sysObjectID", "Uptime", "Contact", "Location"], [
      [["192.168.10.1", "core-sw01", "Cisco IOS Software, C9300", "1.3.6.1.4.1.9.1.2494", "41d 07h 12m", "noc@example.com", "FOH Rack"]],
    ]),
    t("vlans", "VLANs & Trunks", ["VLAN", "Name", "Priorities (PCP)", "Stations", "QinQ Inner", "Packets", "Rate", "Seen Via"], [
      [["10", "Dante", "5, 7", "14", "", "1,248,112", "48.20 Mb/s", "Tagged frames, LLDP"]],
      [["20", "Lighting", "0", "3", "", "35,120", "201.0 kb/s", "Tagged frames, LLDP"]],
      [["30", "Control", "", "0", "", "0", "0 b/s", "LLDP"]],
    ]),
    t("multicast", "Multicast", ["Group", "Port", "Content", "Protocol", "Sources", "IGMP Members", "Packets/s", "Avg Size", "Rate"], [
      [["224.0.1.129", "319", "PTP control", "PTP", "192.168.10.55, 192.168.10.31", "192.168.10.40", "16", "44 B", "61.2 kb/s"]],
      [["239.69.10.31", "5004", "AES67 / ST 2110-30 audio · L24 48000 Hz × 8 (Stage Box 1 : 32)", "RTP (AES67/ST 2110)", "192.168.10.31", "192.168.10.32", "1,000", "300 B", "2.46 Mb/s"]],
      [["239.255.32.5", "4321", "Dante audio flow", "Dante Audio", "192.168.10.32", "192.168.10.40", "1,333", "868 B", "9.82 Mb/s"]],
      [["239.100.1.1", "20000", "Video, likely ST 2110-20", "RTP (AES67/ST 2110)", "192.168.10.95", "192.168.10.96", "135,000", "1240 B", "1.34 Gb/s"]],
      [["239.255.0.1", "5568", "sACN control", "sACN", "192.168.10.80", "", "44", "638 B", "102.4 kb/s"]],
    ]),
    t("protocols", "Protocols", ["Protocol", "Packets", "Bytes", "Share", "Rate"], [
      [["Dante Audio", "2,100,000", "612.0 MB", "61.0 %", "38.10 Mb/s"]],
      [["RTP (AES67/ST 2110)", "754,000", "260.0 MB", "25.9 %", "9.82 Mb/s"]],
      [["PTP", "96,400", "8.9 MB", "0.9 %", "122.4 kb/s"]],
      [["sACN", "17,223", "11.0 MB", "1.1 %", "102.4 kb/s"]],
      [["mDNS", "5,210", "2.1 MB", "0.2 %", "8.1 kb/s"]],
      [["LLDP", "26", "9.1 kB", "0.0 %", "120 b/s"]],
    ]),
    t("local-ports", "Local Ports", ["Port", "Protocol", "Service", "Used By", "Reachable At", "PID"], [
      [["22", "TCP", "SSH", "ssh", "All addresses", ""]],
      [["123", "UDP", "NTP", "chrony", "This computer only", ""]],
      [["1883", "TCP", "MQTT", "AvaScan: MQTT Broker", "All addresses", "812"]],
      [["5353", "UDP", "mDNS", "avahi-daemon", "All addresses", ""]],
      [["8090", "TCP", "", "AvaScan", "This computer only", "812"]],
      [["9090", "TCP", "HTTP", "cockpit", "All addresses", ""]],
    ]),
    t("connections", "Connections", ["Protocol", "Local", "Remote", "State", "PID"], [
      [["TCP", "192.168.10.21:52144", "192.168.10.61:80", "ESTABLISHED", "4120"]],
      [["UDP", "0.0.0.0:5353", "", "", "301"]],
    ]),
    t("events", "Activity", ["Time", "Level", "Message"], [
      [["1s ago", "Info", "PTPv2 clock f0:ad:4e:ff:fe:10:aa:05 on domain 0"]],
      [["3s ago", "Info", "SAP stream \"Playout Main\" from 192.168.10.55"]],
      [["5s ago", "Info", "LLDP neighbor core-sw01 port Gi1/0/12"]],
      [["9s ago", "Info", "Scan started on en0 — 192.168.10.21/24"]],
    ]),
    ...VENDORS.map(([id, title, rows]) => t(id, title, ["Device", "Identifier", "Type", "IP Address", "Last Seen"], rows)),
  ],
};

const APPS = {
  browser: [{ name: "Safari", path: "/Applications/Safari.app" }, { name: "Firefox", path: "/Applications/Firefox.app" }],
  terminal: [{ name: "Terminal", path: "/System/Applications/Utilities/Terminal.app" }, { name: "iTerm", path: "/Applications/iTerm.app" }],
  vnc: [{ name: "Screen Sharing", path: "/System/Applications/Utilities/Screen Sharing.app" }],
};

// A running MQTT broker and Modbus client with a little traffic.
const TOOL_LOG = [
  ["mqtt-broker", "info", "", "Started on port 1883", ""],
  ["mqtt-broker", "info", "192.168.10.40:51522", "Connected as \"ulxd-rx1\"", ""],
  ["mqtt-broker", "info", "192.168.10.40:51522", "Subscribed to stage/#", ""],
  ["mqtt-broker", "in", "192.168.10.40:51522 stage/mic1/battery", "{\"level\": 80}", "7b 22 6c 65 76 65 6c 22 3a 20 38 30 7d"],
  ["mqtt-broker", "out", "stage/mic1/mute", "true", "74 72 75 65"],
  ["pjlink-client", "out", "192.168.10.101:4352", "%1POWR ?", ""],
  ["pjlink-client", "in", "192.168.10.101:4352", "On (1)", ""],
  ["modbus-client", "info", "192.168.10.60:502", "Connected", ""],
  ["modbus-client", "out", "192.168.10.60:502", "FC3 Read holding registers 0–5 (unit 1)", ""],
  ["modbus-client", "in", "192.168.10.60:502", "Holding registers 0–5: 230 231 229 50 0 1", ""],
  ["modbus-client", "out", "192.168.10.60:502", "FC5 Write coils 4 = 1 (unit 1)", ""],
  ["modbus-client", "in", "192.168.10.60:502", "Written", ""],
  ["ntp-client", "info", "", "Searching for servers on en0 — 192.168.10.5/24", ""],
  ["ntp-client", "info", "192.168.10.55", "NTP server found", ""],
  ["ntp-client", "in", "192.168.10.55", "Clock +1.284 ms from this computer's, round trip 0.412 ms. Stratum 1, reference GPS", ""],
  ["rtsp-client", "info", "rtsp://192.168.10.60/stream1", "Media is arriving", ""],
  ["rtsp-client", "in", "rtsp://192.168.10.60/stream1", "Carries H264 video, AAC/48000/2 audio", ""],
  ["rtsp-client", "in", "rtsp://192.168.10.60/stream1", "8.12 Mb/s, 4310 packets, none lost", ""],
  ["rtsp-client", "error", "rtsp://192.168.10.60/stream1", "Nothing received for 10 s. Trying again every 5 s", ""],
].map(([tool, direction, peer, text, hex], i) => ({ seq: i + 1, at: Date.now() - (10 - i) * 1500, tool, direction, peer, text, hex, bytes: hex ? hex.split(" ").length : 0 }));
const running = new Map([
  ["mqtt-broker", { kind: "mqtt-broker", port: 1883, host: "", folder: "", peers: ["192.168.10.40:51522"] }],
  ["modbus-client", { kind: "modbus-client", port: 502, host: "192.168.10.60", folder: "", peers: ["192.168.10.60:502"] }],
  ["ntp-client", { kind: "ntp-client", port: 123, host: "pool.ntp.org", folder: "", peers: ["192.168.10.1:123", "192.168.10.55:123", "203.0.113.7:123"] }],
  ["opcua-client", { kind: "opcua-client", port: 4840, host: "192.168.10.70", folder: "", peers: [] }],
]);

/** The servers an NTP client found: a grandmaster, a switch, one on the internet and one gone quiet. */
const ntpServers = () =>
  [
    ["192.168.10.1", "", "unsynchronized", -3412.6, 0.88, 5, "127.127.1.0"],
    ["192.168.10.55", "", "ok", 1.284, 0.412, 1, "GPS"],
    ["192.168.10.31", "", "silent"],
    ["203.0.113.7", "pool.ntp.org", "ok", 2.071, 14.92, 2, "198.51.100.4"],
  ].map(([address, name, status, offset, roundTrip, stratum, reference]) => ({
    ...{ address, name, status, offset, roundTrip, stratum, reference },
    time: offset === undefined ? null : Date.now() + offset,
  }));

// The address space an OPC UA client browses.
const variable = (name, value, dataType, writable = true) => ({ id: `ns=2;s=${name}`, name, class: "Variable", value, dataType, writable });
const OPCUA_NODES = {
  "": [
    { id: "i=2253", name: "Server", class: "Object" },
    { id: "ns=2;s=AvaScan", name: "AvaScan", class: "Object" },
  ],
  "i=2253": [
    { id: "i=2256", name: "ServerStatus", class: "Variable", value: "ExtensionObject", dataType: "ExtensionObject", writable: false },
    { id: "i=2254", name: "ServerArray", class: "Variable", value: "[urn:avascan:server]", dataType: "String[]", writable: false },
  ],
  "ns=2;s=AvaScan": [
    variable("Counter", "1342", "Int32", false),
    variable("Switch", "false", "Boolean"),
    variable("Level", "0.5", "Double"),
    variable("Number", "-12", "Int16"),
    variable("Text", "Hello from AvaScan", "String"),
  ],
};
const opcuaVariables = () => Object.values(OPCUA_NODES).flat().filter((n) => n.class === "Variable");

function opcuaRequest({ op, node, nodes, value }) {
  switch (op) {
    case "browse":
      return OPCUA_NODES[node] ?? [];
    case "read":
      return opcuaVariables().filter((n) => nodes.includes(n.id));
    case "write": {
      const target = opcuaVariables().find((n) => n.id === node);
      target.value = value;
      return target;
    }
  }
}

// A few packets of one device for the packet analyzer.
const hex = (text) => [...new TextEncoder().encode(text)].map((b) => b.toString(16).padStart(2, "0")).join("");
const ETHERNET = "01005e000181001dc14a0b210800";
const IPV4 = "45b8004a00004000011100000a0a0a1fe0000181";
const PACKETS = [
  ["PTP", "224.0.1.129", "PTPv2 Sync, domain 0, clock 00:1d:c1:ff:fe:4a:0b:21", [], "013f013f00360000", "PTP", "00020000"],
  ["RTP (AES67/ST 2110)", "239.69.1.31", "Payload type 97, sequence 4660, timestamp 48000, SSRC 0x0badcafe", [], "138c138c01280000", "RTP", "80611234"],
  ["RTP (AES67/ST 2110)", "239.69.1.31", "Payload type 97, sequence 4664, timestamp 48192, SSRC 0x0badcafe", ["RTP sequence gap: 3 packets lost"], "138c138c01280000", "RTP", "80611238"],
  ["mDNS", "224.0.0.251", "Response: Stagebox-A._netaudio-arc._udp.local (SRV) and 2 more", [], "14e914e900400000", "mDNS", hex("Stagebox-A")],
  ["HTTP", "192.168.10.21", "49152 → 80 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0", ["TCP connection reset"], "c000005000000001", "TCP", ""],
].map(([protocol, destination, info, problems, transport, title, payload], i) => {
  const bytes = ETHERNET + IPV4 + transport + payload + hex(" AvaScan preview payload");
  const row = { id: i + 1, time: i * 0.125, source: "192.168.10.31", destination, protocol, length: bytes.length / 2, info, problems };
  const layers = [
    { title: "Ethernet", start: 0, end: 14, fields: [{ name: "Destination", value: "01:00:5e:00:01:81 (multicast)" }, { name: "Source", value: "00:1d:c1:4a:0b:21" }] },
    { title: "IPv4", start: 14, end: 34, fields: [{ name: "Source", value: "192.168.10.31" }, { name: "Destination", value: destination }, { name: "DSCP", value: "46 (EF)" }, { name: "TTL", value: "1" }] },
    { title, start: 34, end: 42, fields: [{ name: "Summary", value: info }] },
  ];
  return { row, layers, payload: 42, bytes };
});
let analyzerPaused = false;

function analyzerPackets({ text, problemsOnly }) {
  const wanted = text.trim().toLowerCase();
  const matching = PACKETS.filter((p) => (!problemsOnly || p.row.problems.length) && JSON.stringify(p).toLowerCase().includes(wanted));
  return {
    target: "192.168.10.31",
    paused: analyzerPaused,
    recorded: PACKETS.length,
    dropped: 0,
    problems: PACKETS.filter((p) => p.row.problems.length).length,
    matched: matching.length,
    rows: matching.map((p) => p.row),
  };
}

let toolLog = TOOL_LOG;
let forgotten = null; // the known good state before the last change, for Undo
let cleared = null; // the tables before the last Clear, for Undo

/** Hands a file to the browser's downloads. */
function download(name, contents) {
  const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob([contents])), download: name });
  link.click();
  URL.revokeObjectURL(link.href);
  return true;
}

function setScanning(scanning) {
  Object.assign(SNAPSHOT, { scanning, captureStatus: scanning ? "Capturing" : "" });
}

export async function invoke(command, args) {
  switch (command) {
    case "start_scan":
    case "stop_scan":
      return setScanning(command === "start_scan");
    case "clear_results":
      cleared = SNAPSHOT.tables;
      SNAPSHOT.tables = cleared.map((table) => ({ ...table, rows: [] }));
      return null;
    case "restore_results":
      SNAPSHOT.tables = cleared ?? SNAPSHOT.tables;
      return null;
    case "save_known_good":
    case "forget_known_good":
      forgotten = SNAPSHOT.knownGood;
      SNAPSHOT.knownGood = command === "save_known_good" ? { network: "192.168.10.0/24", saved: Date.now() / 1000, devices: 10 } : null;
      return null;
    case "restore_known_good":
      SNAPSHOT.knownGood = forgotten;
      return null;
    case "start_dhcp":
      SNAPSHOT.dhcp = args.config;
      return null;
    case "stop_dhcp":
      SNAPSHOT.dhcp = null;
      return null;
    case "save_text":
      return download(args.name, args.text);
    case "save_packets":
      return download(args.name, "");
    case "tool_clear_log":
      toolLog = toolLog.filter((e) => e.tool !== args.kind);
      return null;
    case "analyzer_packets":
      return analyzerPackets(args.query);
    case "analyzer_packet":
      return PACKETS.find((p) => p.row.id === args.id) ?? null;
    case "analyzer_pause":
      analyzerPaused = args.paused;
      return null;
    case "tools":
      return { running: [...running.values()], log: toolLog.filter((e) => e.seq > args.since) };
    case "tool_start":
      running.set(args.config.kind, { ...args.config, peers: [] });
      return null;
    case "preview_open":
      throw "The sample data has no video";
    case "tool_request":
      return args.kind === "ntp-client" ? ntpServers() : opcuaRequest(args.request);
    case "tool_stop":
      running.delete(args.kind);
      return null;
    case "interfaces":
      return [SNAPSHOT.interface];
    case "snapshot":
      return structuredClone(SNAPSHOT);
    case "installed_apps":
      return [...APPS[args.role]];
    case "choose_app":
      return { name: "My App", path: "/Applications/My App.app" };
    case "open_link":
      window.open(args.url, "_blank");
      return null;
    default:
      return null;
  }
}
