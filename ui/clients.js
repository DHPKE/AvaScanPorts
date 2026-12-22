// Command forms for the test clients: dropdowns and fields that build the text
// command a client runs, so common tests need no options typed by hand.

const option = ([value, text], selected) =>
  `<option value="${value}"${String(value) === String(selected) ? " selected" : ""}>${text}</option>`;
const select = (id, label, options, selected) =>
  `<label>${label} <select id="${id}" class="text-field">${options.map((o) => option(o, selected)).join("")}</select></label>`;
const number = (id, label, min, max, value) =>
  `<label>${label} <input id="${id}" class="text-field narrow" type="number" min="${min}" max="${max}" value="${value}"></label>`;
const values = (list, unit) => list.map((v) => [v, `${v}${unit}`]);

const IPERF3 = {
  button: "Run Test",
  html: () => `
    ${select("ip-direction", "Direction", [["", "Upload"], ["-R", "Download (-R)"]])}
    ${select("ip-protocol", "Protocol", [["", "TCP"], ["-u", "UDP (-u)"]])}
    ${select("ip-streams", "Streams", values([1, 2, 4, 8, 16], ""))}
    ${select("ip-time", "Duration", values([5, 10, 30, 60, 120, 300], " s"), 10)}
    ${select("ip-rate", "UDP rate", [["1M", "1 Mbit/s"], ["10M", "10 Mbit/s"], ["100M", "100 Mbit/s"], ["500M", "500 Mbit/s"], ["1G", "1 Gbit/s"]], "10M")}
    ${select("ip-length", "Length", [["", "Default"], ["1200", "1200 B"], ["1400", "1400 B"], ["8K", "8 KB"], ["128K", "128 KB (TCP)"]])}`,
  update($) {
    $("ip-rate").disabled = !$("ip-protocol").value;
  },
  command($) {
    const udp = $("ip-protocol").value;
    const length = $("ip-length").value;
    return [
      $("ip-direction").value,
      udp,
      `-P ${$("ip-streams").value}`,
      `-t ${$("ip-time").value}`,
      udp && `-b ${$("ip-rate").value}`,
      length && `-l ${length}`,
    ].filter(Boolean).join(" ");
  },
};

const FUNCTIONS = [
  [1, "FC1 Read Coils"],
  [2, "FC2 Read Discrete Inputs"],
  [3, "FC3 Read Holding Registers"],
  [4, "FC4 Read Input Registers"],
  [5, "FC5 Write Single Coil"],
  [6, "FC6 Write Single Register"],
  [15, "FC15 Write Multiple Coils"],
  [16, "FC16 Write Multiple Registers"],
];
const VALUE_HINTS = {
  6: "1234, -5 or 0x1F",
  15: "[1, 0, 1, 1] or on off on",
  16: "[100, 200, -1] or 100 200 0xFF",
};

const MODBUS = {
  button: "Send",
  html: () => `
    ${number("mb-unit", "Unit", 0, 255, 1)}
    ${select("mb-function", "Function", FUNCTIONS, 3)}
    ${number("mb-address", "Address", 0, 65535, 0)}
    ${number("mb-count", "Count", 1, 2000, 10)}
    ${select("mb-coil", "Value", [["on", "On"], ["off", "Off"]])}
    <label>Values <input id="mb-values" class="text-field wide" spellcheck="false"></label>`,
  update($) {
    const fc = Number($("mb-function").value);
    const show = (id, visible) => ($(id).closest("label").hidden = !visible);
    show("mb-count", fc <= 4);
    show("mb-coil", fc === 5);
    show("mb-values", fc === 6 || fc >= 15);
    $("mb-values").placeholder = VALUE_HINTS[fc] ?? "";
  },
  command($) {
    const fc = Number($("mb-function").value);
    const data = fc <= 4 ? $("mb-count").value : fc === 5 ? $("mb-coil").value : $("mb-values").value.trim();
    return `${$("mb-unit").value} fc${fc} ${$("mb-address").value} ${data}`;
  },
};

const text = (id, label, placeholder) =>
  `<label>${label} <input id="${id}" class="text-field wide" placeholder="${placeholder}" spellcheck="false"></label>`;

// The field "send-address" travels as the address of the message.
const MQTT = {
  button: "Send",
  html: () => `
    ${select("mq-action", "Action", [["subscribe", "Subscribe"], ["unsubscribe", "Unsubscribe"], ["publish", "Publish"], ["retain", "Publish and retain"]])}
    ${text("send-address", "Topic", "stage/# or stage/mic1")}
    ${text("mq-payload", "Message", "Text or JSON")}`,
  update($) {
    $("mq-payload").closest("label").hidden = $("mq-action").value.endsWith("subscribe");
  },
  command($) {
    const action = $("mq-action").value;
    return action.endsWith("subscribe") ? action : `${action} ${$("mq-payload").value}`;
  },
};

const HTTP = {
  button: "Send",
  html: () => `
    ${select("ht-method", "Method", ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => [m, m]))}
    ${text("send-address", "Path", "/api/status")}
    ${text("ht-body", "Body", "Text or JSON")}`,
  update($) {
    $("ht-body").closest("label").hidden = !hasBody($);
  },
  command($) {
    return hasBody($) ? `${$("ht-method").value} ${$("ht-body").value}` : $("ht-method").value;
  },
};
const hasBody = ($) => ["POST", "PUT", "PATCH", "DELETE"].includes($("ht-method").value);

const CUSTOM = "custom";
const PJLINK_COMMANDS = [
  ["%1POWR ?", "Power: ask"],
  ["%1POWR 1", "Power: on"],
  ["%1POWR 0", "Power: standby"],
  ["%1AVMT ?", "Mute: ask"],
  ["%1AVMT 31", "Mute picture and sound"],
  ["%1AVMT 30", "Unmute picture and sound"],
  ["%1INPT ?", "Input: ask"],
  ["%1INST ?", "Input: list"],
  ["%1INPT 11", "Input: RGB 1"],
  ["%1INPT 21", "Input: Video 1"],
  ["%1INPT 31", "Input: Digital 1"],
  ["%1INPT 32", "Input: Digital 2"],
  ["%1INPT 51", "Input: Network 1"],
  ["%1LAMP ?", "Lamp hours"],
  ["%1ERST ?", "Faults"],
  ["%1NAME ?", "Name"],
  ["%1INF1 ?", "Manufacturer"],
  ["%1INF2 ?", "Model"],
  ["%1CLSS ?", "PJLink class"],
  ["%2IRES ?", "Input resolution (class 2)"],
  ["%2FILT ?", "Filter hours (class 2)"],
  ["%2SVER ?", "Firmware (class 2)"],
  [CUSTOM, "Custom…"],
];

const PJLINK = {
  button: "Send",
  html: () => `
    ${select("pj-command", "Command", PJLINK_COMMANDS)}
    ${text("pj-custom", "Custom", "%2FREZ 1")}`,
  update($) {
    $("pj-custom").closest("label").hidden = $("pj-command").value !== CUSTOM;
  },
  command($) {
    const command = $("pj-command").value;
    return command === CUSTOM ? $("pj-custom").value.trim() : command;
  },
};

/** Forms by tool kind. */
export const FORMS = {
  "iperf3-client": IPERF3,
  "modbus-client": MODBUS,
  "mqtt-client": MQTT,
  "http-client": HTTP,
  "pjlink-client": PJLINK,
};

/** Fills a form with the values it had last time and keeps it in step with its choices. */
export function wireForm(kind, form, $) {
  const fields = [...form.querySelectorAll("input, select")];
  const saved = JSON.parse(localStorage.getItem(`avascan.form.${kind}`) ?? "{}");
  for (const field of fields) if (field.id in saved) field.value = saved[field.id];
  const update = () => FORMS[kind].update($);
  form.addEventListener("change", update);
  update();
  return () => localStorage.setItem(`avascan.form.${kind}`, JSON.stringify(Object.fromEntries(fields.map((f) => [f.id, f.value]))));
}
