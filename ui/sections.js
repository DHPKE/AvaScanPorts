// Sidebar layout: groups of sections, each backed by a table from the engine.

const icon = (d) => `<svg class="symbol" viewBox="0 0 24 24"><path d="${d}"/></svg>`;

export const ICONS = {
  overview: icon("M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z"),
  changes: icon("M4 12a8 8 0 0 1 14-5l2 2M20 4v5h-5M20 12a8 8 0 0 1-14 5l-2-2M4 20v-5h5"),
  hosts: icon("M3 5h18v11H3zM8 20h8M12 16v4"),
  dante: icon("M4 12h2l2-6 4 12 3-9 2 3h3"),
  nmos: icon("M12 3 3 8l9 5 9-5-9-5zM3 13l9 5 9-5"),
  streams: icon("M4 10v4M8 7v10M12 4v16M16 8v8M20 11v2"),
  st2110: icon("M4 5h16v11H4zM4 20h16M8 5v11M12 5v11M16 5v11"),
  ipmx: icon("M3 5h11v8H3zM10 13v6h11v-8h-7M6 9h5"),
  sdvoe: icon("M3 5h8v6H3zM13 13h8v6h-8zM7 11v5h6M17 13V8h-6"),
  ptp: icon("M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2"),
  artnet: icon("M9 3h6l-1 6h-4zM12 9v3M6 21l6-9 6 9"),
  sacn: icon("M12 4a8 8 0 1 0 0 16M12 8a4 4 0 1 0 0 8M16 12h5"),
  universes: icon("M4 6h16M4 12h16M4 18h16M8 4v4M14 10v4M10 16v4"),
  mdns: icon("M5 12a7 7 0 0 1 14 0M8.5 12a3.5 3.5 0 0 1 7 0M12 12v8"),
  lldp: icon("M4 9h16v6H4zM7 12h.01M10 12h.01M13 12h.01M16 12h4"),
  snmp: icon("M4 19V9M9 19V5M14 19v-7M19 19v-3"),
  multicast: icon("M5 12h4M9 12l6-6M9 12h10M9 12l6 6M15 6h4M15 18h4"),
  vlans: icon("M4 5h16M4 10h16M4 15h10M4 20h6M18 14l3 3-3 3"),
  protocols: icon("M4 20V4M4 20h16M8 16v-4M12 16V8M16 16v-6"),
  connections: icon("M7 7h10M13 3l4 4-4 4M17 17H7M11 13l-4 4 4 4"),
  "local-ports": icon("M4 5h16v14H4zM8 15v-4h2V9h4v2h2v4z"),
  events: icon("M5 4h14v16H5zM9 8h6M9 12h6M9 16h3"),
  services: icon("M4 5h16v5H4zM4 14h16v5H4zM8 7.5h.01M8 16.5h.01M12 7.5h5M12 16.5h5"),
  ndi: icon("M3 6h13v12H3zM16 10l5-3v10l-5-3"),
  "stream-omt": icon("M3 6h13v12H3zM16 10l5-3v10l-5-3M7 12h5"),
  projectors: icon("M3 8h18v8H3zM15 12a2 2 0 1 0 .01 0M6 12h3M6 16v3M18 16v3"),
  "live-streams": icon("M4 5h16v14H4zM10 9l5 3-5 3z"),
  psn: icon("M12 21s6-6 6-11a6 6 0 0 0-12 0c0 5 6 11 6 11zM12 10h.01"),
  "ableton-link": icon("M9 15l6-6M8 11l-2 2a4 4 0 0 0 5 5l2-2M16 13l2-2a4 4 0 0 0-5-5l-2 2"),
  oscquery: icon("M4 6h6M4 12h10M4 18h6M14 6h6M18 12h2M14 18h6"),
  clx: icon("M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4z"),
  audio: icon("M4 9v6h4l5 4V5L8 9zM16.5 9a4 4 0 0 1 0 6M19 6.5a8 8 0 0 1 0 11"),
  light: icon("M9 18h6M10 21h4M12 3a6 6 0 0 0-3.5 10.9c.6.5.9 1.2.9 2.1h5.2c0-.9.3-1.6.9-2.1A6 6 0 0 0 12 3z"),
  control: icon("M5 4v6m0 4v6M12 4v2m0 4v10M19 4v9m0 4v3M3 12h4M10 8h4M17 15h4"),
  muted: icon("M4 9v6h4l5 4V5L8 9zM17 10l4 4M21 10l-4 4"),
  close: icon("m7 7 10 10M17 7 7 17"),
  fullscreen: icon("M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5"),
  play: icon("M7 5l11 7-11 7z"),
  keys: icon("M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z"),
  back: icon("m14 6-6 6 6 6"),
  sort: icon("m7 14 5-5 5 5"),
  in: icon("M19 12H5m6-6-6 6 6 6"),
  out: icon("M5 12h14m-6-6 6 6-6 6"),
  info: icon("M12 12h.01"),
  error: icon("M12 5v9M12 18.5h.01"),
  vendors: icon("M4 8l8-4 8 4-8 4zM4 12l8 4 8-4M4 16l8 4 8-4"),
  dhcp: icon("M12 3v4M12 17v4M3 12h4M17 12h4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z"),
  link: icon("M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"),
  terminal: icon("M4 5h16v14H4zM7 9l3 3-3 3M12 15h5"),
  screen: icon("M3 4h18v12H3zM9 20h6M12 16v4M9 8l5 2-2 1-1 2z"),
  issues: icon("M12 3 2 20h20L12 3zM12 10v4M12 17h.01"),
  chevron: icon("M9 6l6 6-6 6"),
  server: icon("M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01"),
  client: icon("M5 12h11M12 8l4 4-4 4M19 5v14"),
};

const PROTOCOL_PREFIX = "stream-";

/** The section of a streaming protocol, listed under Live Streams. */
const protocol = (id, title) => ({ id: `${PROTOCOL_PREFIX}${id}`, title, icon: "live-streams", child: true });

export const isProtocol = (section) => section.startsWith(PROTOCOL_PREFIX);

/** What the page of a streaming protocol switches between: the streams found, and its two tools. */
export const PROTOCOL_PAGES = [
  { id: "streams", title: "Streams" },
  { id: "client", title: "Check" },
  { id: "server", title: "Test Image" },
];

/** The tool behind a page of a streaming protocol, such as `rtsp-client`. */
export const protocolTool = (section, page) => `${section.slice(PROTOCOL_PREFIX.length)}-${page}`;
/** The section with the check `kind`, such as `rtsp-client`. */
export const sectionOfCheck = (kind) => PROTOCOL_PREFIX + kind.replace(/-client$/, "");

/** Other words the sidebar search finds a section by. */
const PROTOCOL_KEYWORDS = "Streaming Stream Check Test Image";
const KEYWORDS = {
  changes: "known good baseline new missing compare",
  "stream-webrtc": "WHEP",
  "stream-omt": "Open Media Transport vMix",
  "tool-ntp-client": "time clock",
  "local-ports": "used occupied in use listening conflict",
  st2110: "SMPTE video",
  ipmx: "VSF TR-10",
  sdvoe: "BlueRiver encoder decoder",
};
export const keywordsOf = ({ id }) => `${KEYWORDS[id] ?? ""} ${isProtocol(id) ? PROTOCOL_KEYWORDS : ""}`;

/** What the empty pages of streams say about finding them. */
export const STREAMS_HINT =
  "A scan lists the streaming servers it finds with their streams, the streams you saved, and those that pass this computer. Double-click a stream to check and preview it. A server whose streams have unusual names is listed without them: open its check and complete the address. SRT also lists the outputs of every vMix that send, and senders that call in vain.";
const MEDIA_STREAMS_HINT =
  "A scan lists the streams that senders describe over NMOS or announce over SAP, and those whose traffic passes this computer.";
/** What other empty pages say about it, where a scan finds less than one might expect. */
export const HINTS = {
  "stream-omt": "Lists the Open Media Transport sources that announce themselves on this network or at an OMT discovery server during a scan.",
  st2110: MEDIA_STREAMS_HINT,
  ipmx: MEDIA_STREAMS_HINT,
  ndi: "Lists the NDI sources that announce themselves on this network during a scan. Where AvaScan runs on a computer with NDI's own library, it also lists those of the Discovery Servers set in NDI Access Manager.",
  sdvoe: "A scan lists the encoders and decoders that announce themselves on this network, and those a BlueRiver control server knows.",
};

const SAVED_STATUS = ["Online", "Offline", "Not checked"];
const SCHEMES = { RTSP: "rtsp", RTMP: "rtmp", HLS: "http", SRT: "srt", WebRTC: "http" };

/** What a row of the live streams describes: { kind, protocol, address, saved }, or null for other tables. */
export function streamOf(table, row) {
  if (table.id === "stream-omt") {
    const [ip, port] = ["IP Address", "Port"].map((c) => cell(table, row, c));
    return { kind: "omt-client", protocol: "OMT", address: `omt://${ip}:${port}`, saved: false };
  }
  if (table.id !== "live-streams" && !isProtocol(table.id)) return null;
  const [protocol, status, server, address] = ["Protocol", "Status", "Server Address", "Stream"].map((c) => cell(table, row, c));
  if (["Sender", "Calling"].includes(status)) return null; // these send to others, nobody can fetch from them
  const start = status === "Server" ? `${SCHEMES[protocol]}://${server}` : ""; // the user adds which stream
  return { kind: `${protocol.toLowerCase()}-client`, protocol, address: address || start, saved: SAVED_STATUS.includes(status) };
}

/** The preview of the stream or NDI source in a row: { kind, host, title }, or null if its address is unknown. */
export function previewOf(table, row) {
  const [address, port] = ["IP Address", "Port"].map((c) => cell(table, row, c));
  if (table.id === "ndi") return { kind: "ndi-client", host: `ndi://${address}:${port}`, title: `NDI · ${cell(table, row, "Source")}` };
  const stream = cell(table, row, "Stream") && streamOf(table, row);
  return stream ? { kind: stream.kind, host: stream.address, title: `${stream.protocol} · ${stream.address}` } : null;
}

/**
 * The sidebar. A collapsed group shows how many of its entries found something,
 * or with `counts` how many rows that table has. A `child` belongs to the item
 * above it, whose table lists its rows too unless they are `separate`.
 */
export const SECTIONS = [
  {
    group: null,
    items: [
      { id: "overview", title: "Overview" },
      { id: "issues", title: "Issues" },
      { id: "changes", title: "Changes" },
    ],
  },
  {
    group: "Devices",
    counts: { table: "hosts", noun: "device" },
    items: [
      { id: "hosts", title: "All Devices" },
      { id: "services", title: "Services & Ports" },
    ],
  },
  {
    group: "Show Control",
    items: [
      { id: "artnet", title: "Art-Net" },
      { id: "sacn", title: "sACN" },
      { id: "projectors", title: "Projectors (PJLink)" },
      { id: "psn", title: "PosiStageNet" },
      { id: "oscquery", title: "OSCQuery" },
      { id: "ableton-link", title: "Ableton Link" },
      { id: "clx", title: "CLX Decks" },
    ],
  },
  // One item per vendor protocol table the engine sends (ids "vendor-…").
  { group: "Vendor Protocols", tablePrefix: "vendor-" },
  {
    group: "Media & Timing",
    items: [
      { id: "live-streams", title: "Live Streams" },
      protocol("rtsp", "RTSP"),
      protocol("rtmp", "RTMP"),
      protocol("hls", "HLS"),
      protocol("srt", "SRT"),
      protocol("webrtc", "WebRTC"),
      protocol("mpeg-ts", "MPEG-TS"),
      { id: "stream-omt", title: "OMT", child: true, separate: true },
      { id: "ndi", title: "NDI", child: true, separate: true },
      { id: "dante", title: "Dante" },
      { id: "nmos", title: "NMOS" },
      { id: "streams", title: "AES67 / SAP" },
      { id: "st2110", title: "ST 2110" },
      { id: "ipmx", title: "IPMX" },
      { id: "sdvoe", title: "SDVoE" },
      { id: "ptp", title: "PTP Clocks" },
      { id: "universes", title: "DMX Universes" },
      { id: "mdns", title: "mDNS Services" },
    ],
  },
  {
    group: "Infrastructure",
    items: [
      { id: "lldp", title: "LLDP Neighbors" },
      { id: "dhcp", title: "DHCP" },
      { id: "snmp", title: "SNMP Agents" },
      { id: "vlans", title: "VLANs & Trunks" },
      { id: "multicast", title: "Multicast" },
    ],
  },
  {
    group: "Test Servers",
    items: [{ id: "dhcp-server", title: "DHCP Server", icon: "dhcp" }],
    tools: ["tcp-server", "udp-server", "websocket-server", "mqtt-broker", "http-server", "iperf3-server",
      "tftp-server", "ntp-server", "osc", "syslog", "snmp-traps", "modbus-server", "opcua-server"],
    icon: "server",
  },
  { group: "Clients", tools: ["tcp-client", "udp-client", "websocket-client", "http-client", "mqtt-client", "pjlink-client", "ntp-client", "iperf3-client", "modbus-client", "opcua-client"], icon: "client" },
  {
    group: "Analysis",
    counts: { table: "protocols", noun: "protocol" },
    items: [
      { id: "protocols", title: "Protocols" },
      { id: "local-ports", title: "Local Ports" },
      { id: "connections", title: "Connections" },
      { id: "events", title: "Activity" },
    ],
  },
];

/** Icons of the vendor protocols, by what the devices do; the others share one. */
export const VENDOR_ICONS = {
  "vendor-qsys": "audio",
  "vendor-avdecc": "audio",
  "vendor-hiqnet": "audio",
  "vendor-livewire": "audio",
  "vendor-shure": "audio",
  "vendor-bose": "audio",
  "vendor-dlive": "audio",
  "vendor-yamaha": "audio",
  "vendor-kinet": "light",
  "vendor-prodjlink": "clx",
  "vendor-tcnet": "clx",
  "vendor-crestron": "control",
  "vendor-amx": "control",
  "vendor-watchout": "ndi",
  "vendor-qlab": "play",
  "vendor-streamdeck": "keys",
};

/** The counts on the overview: table id, label, and which rows count if not all. */
export const COUNTS = [
  { id: "changes", title: "Changes" },
  { id: "hosts", title: "Devices" },
  { id: "services", title: "Open Services" },
  { id: "dante", title: "Dante" },
  { id: "nmos", title: "NMOS" },
  { id: "streams", title: "AES67 Streams" },
  { id: "st2110", title: "ST 2110 Streams" },
  { id: "ipmx", title: "IPMX Streams" },
  { id: "sdvoe", title: "SDVoE Devices" },
  { id: "live-streams", title: "Live Streams" },
  { id: "ndi", title: "NDI Sources" },
  { id: "ptp", title: "PTP Masters", counts: (t, r) => cell(t, r, "State") !== "Slave" },
  { id: "artnet", title: "Art-Net Nodes" },
  { id: "sacn", title: "sACN Sources" },
  { id: "projectors", title: "Projectors" },
  { id: "dhcp", title: "Waiting for DHCP", counts: (t, r) => r.highlight },
  { id: "lldp", title: "LLDP Neighbors" },
  { id: "vlans", title: "VLANs" },
  { id: "multicast", title: "Multicast Groups" },
  { id: "local-ports", title: "Local Ports" },
];

/** Reads a cell of `row` by column title. */
export function cell(table, row, column) {
  return row.cells[table.columns.indexOf(column)] ?? "";
}

// ---------- Tables ----------

/** The column of link buttons, in tables whose rows can have links. */
export const OPEN = "Open";

/**
 * How tables differ from the order the engine sends: columns to `lead` with
 * (the Open column follows them), columns to `trail`, columns only the details
 * show, the column that names a row, and the column to group rows by.
 */
const LAYOUTS = {
  hosts: { lead: ["IP Address", "Name"], trail: ["Found Via"], detailsOnly: ["Known As"] },
  services: { lead: ["IP Address", "Name"], groupBy: "IP Address", groupLabel: "Name" },
  mdns: { lead: ["Address", "Host"], groupBy: "Address", groupLabel: "Host" },
  "dhcp-network": { lead: ["IP Address", "Name"] },
  issues: { primary: "Problem" },
  changes: { primary: "Name" },
  protocols: { primary: "Protocol" },
  events: { primary: "Message" },
  ptp: { primary: "Clock ID" },
};

export const layoutOf = (table) => LAYOUTS[table.id] ?? {};

/** The titles of the columns on show, in order. They never depend on the rows. */
export function shownColumns(table) {
  const { lead = [], trail = [], detailsOnly = [] } = layoutOf(table);
  const placed = [...lead, ...trail, ...detailsOnly];
  const others = table.columns.filter((c) => !placed.includes(c));
  return [...lead, ...(table.opens ? [OPEN] : []), ...others, ...trail];
}

/** Columns holding addresses and identifiers render in the monospaced face. */
export const isMonoColumn = (column) =>
  /IP|MAC|Address|ID|Grandmaster|Group|Chassis|CID|Local|Remote|Multicast|Destination|Reference Clock|^Sources?$/.test(column);

/** Columns holding amounts line up on the right. */
export const isAmountColumn = (column) =>
  /^(Packets|Bytes|Share|Rate|Packets\/s|Avg Size|Stations|Channels|Devices|Senders|Receivers|OSC Methods|Tempo)$/.test(column);

/** Columns whose value says how the row is doing; highlighted rows colour it. */
export const isStateColumn = (column) => /^(Severity|Status|State|DHCP|Level|Change)$/.test(column);

/**
 * Smallest column widths in pixels by kind of content, first match wins; wider
 * windows scale them up in proportion. Widths depend on the column alone,
 * never on the rows, so columns stay put while data arrives and changes.
 */
const COLUMN_WIDTHS = [
  [/^Open$/, 286],
  [/Description|Details|Message|TXT|Services|Capabilities|sysDescr|Content|Format|Sends|Members|VLANs|What to Do|Tagged|Found Via|Seen Via|Extensions|Faults|^Stream$/, 220],
  [/Clock ID|Grandmaster|CID|Node ID|Session ID|Peer ID|Identifier|Destination|Reference Clock/, 220],
  [/MAC|Chassis|sysObjectID|^Local$|^Remote$/, 160],
  [/IP Address|Address$|DHCP Server|Multicast|^Group$|^Sources?$|^State$/, 140],
  [/^(PID|VLAN|Universe|Domain|Steps|Channels|Share|Level|ESTA|API|Version)$/, 80],
  [/^(Port|OSC Port|Deck|Number|Length|Transport|OSC Methods|PJLink Class|Last Asked|Priority( \d)?|Native VLAN|QinQ Inner|Packets|Packets\/s|Bytes|Rate|Avg Size|Devices|Senders|Receivers|Stations|Universes|Severity|Status|Change|Class|Protocol|Role|Uptime|Since|Last Seen|Time|Packet Time|Accuracy)$/, 100],
];
const DEFAULT_COLUMN_WIDTH = 140;

export const columnWidth = (column) => COLUMN_WIDTHS.find(([pattern]) => pattern.test(column))?.[1] ?? DEFAULT_COLUMN_WIDTH;
