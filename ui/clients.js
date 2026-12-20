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

/** Forms by tool kind. */
export const FORMS = { "iperf3-client": IPERF3, "modbus-client": MODBUS };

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
