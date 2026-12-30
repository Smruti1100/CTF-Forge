// Challenge data is only ever written with textContent, never as HTML.
const $ = (id) => document.getElementById(id);

const MODULES = [
  ["Forensics", ""], ["Crypto & Encoding", "v0.3"], ["Steganography", "v0.4"],
  ["Utilities", "v0.5"], ["Network", "v0.6"], ["Web CTF", "v0.7"],
  ["Reverse Engineering", "v0.8"], ["Workspace", "v1.0"],
];
for (const [name, version] of MODULES) {
  const card = document.createElement("div");
  const note = document.createElement("small");
  card.textContent = name;
  note.textContent = version ? `Planned for ${version}` : "Basics ready";
  card.append(note);
  $("modules").append(card);
}

let worker, tools = [], input = null, busy = false;

function update() {
  $("run").disabled = busy || !input || !tools.length;
  $("cancel").disabled = !busy;
}

function setInput(blob, label) {
  input = blob;
  $("source").textContent = blob ? `${label} (${blob.size} bytes)` : "No input yet";
  $("chain").disabled = true;
  $("report").replaceChildren();
  $("preview").textContent = "";
  update();
}

function show(result) {
  $("report").replaceChildren(...result.report.flatMap(({ label, value }) => {
    const dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = value;
    return [dt, dd];
  }));
  $("preview").textContent =
    result.preview + (result.truncated ? "\n… (preview truncated)" : "");
}

function start() {
  worker = new Worker("worker.js", { type: "module" });
  worker.onmessage = ({ data }) => {
    if (data.type === "progress") {
      $("status").textContent = `Working… ${Math.round(data.done * 100)}%`;
      return;
    }
    busy = false;
    if (data.type === "tools") {
      const chosen = $("tool").value;
      tools = data.tools;
      $("tool").replaceChildren(...tools.map((t) => new Option(t.name, t.id)));
      if (chosen) $("tool").value = chosen;
      pickTool();
      $("status").textContent = "Engine ready · local processing";
    } else if (data.type === "result") {
      show(data);
      $("chain").disabled = false;
      $("status").textContent = "Done";
    } else if (data.type === "output") {
      $("text").value = "";
      setInput(data.blob, "Output of previous tool");
    } else {
      $("report").replaceChildren();
      $("preview").textContent = data.message;
      $("status").textContent = "Error";
      if (data.fatal) restart();
    }
    update();
  };
  // A crashed WASM instance can't be trusted, so replace the worker.
  worker.onerror = () => {
    worker.terminate();
    $("status").textContent = "Engine failed. Reload the page.";
  };
  worker.postMessage({ type: "list" });
}

// Controls are built from each tool's own parameter list.
function pickTool() {
  const tool = tools.find((t) => t.id === $("tool").value);
  $("desc").textContent = tool.description;
  $("params").replaceChildren(...tool.params.map((p) => {
    const label = document.createElement("label");
    const control = document.createElement(p.choices.length ? "select" : "input");
    control.append(...p.choices.map((c) => new Option(c, c)));
    control.name = p.id;
    control.value = p.default;
    label.append(`${p.label} `, control);
    return label;
  }));
}
function restart() {
  worker.terminate();
  busy = false;
  tools = [];
  $("chain").disabled = true;
  update();
  start();
}
$("tool").onchange = pickTool;
$("cancel").onclick = restart;
$("run").onclick = () => {
  busy = true;
  update();
  $("chain").disabled = true;
  $("status").textContent = "Working…";
  const params = Object.fromEntries(
    [...$("params").querySelectorAll("[name]")].map((c) => [c.name, c.value]));
  worker.postMessage({ type: "run", tool: $("tool").value, params, input });
};
$("chain").onclick = () => worker.postMessage({ type: "output" });
$("text").oninput = () => {
  const value = $("text").value;
  $("file").value = "";
  setInput(value ? new Blob([value]) : null, "Pasted text");
};
const useFile = (file) => {
  if (!file) return;
  $("text").value = "";
  setInput(file, file.name);
};
$("file").onchange = () => useFile($("file").files[0]);
for (const type of ["dragover", "drop"]) {
  // Stop the browser from opening a dropped file as a page.
  addEventListener(type, (e) => e.preventDefault());
}
$("drop").ondragover = () => $("drop").classList.add("over");
$("drop").ondragleave = () => $("drop").classList.remove("over");
$("drop").ondrop = (e) => {
  $("drop").classList.remove("over");
  useFile(e.dataTransfer.files[0]);
};

start();
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js").catch(() => {
    console.warn("Offline cache unavailable (is the certificate trusted?)");
  });
}
