// Challenge data is only ever written with textContent, never as HTML.
const $ = (id) => document.getElementById(id);

const MODULES = [
  ["Forensics", "v0.2"], ["Crypto & Encoding", "v0.3"], ["Steganography", "v0.4"],
  ["Utilities", "v0.5"], ["Network", "v0.6"], ["Web CTF", "v0.7"],
  ["Reverse Engineering", "v0.8"], ["Workspace", "v1.0"],
];
for (const [name, version] of MODULES) {
  const card = document.createElement("div");
  const note = document.createElement("small");
  card.textContent = name;
  note.textContent = `Planned for ${version}`;
  card.append(note);
  $("modules").append(card);
}

let worker, tools = [], input = null, busy = false;

function update() {
  $("run").disabled = busy || !input || !tools.length;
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
  $("preview").textContent = result.passthrough ? "" :
    result.preview + (result.truncated ? "\n… (preview truncated)" : "");
}

function start() {
  worker = new Worker("worker.js", { type: "module" });
  worker.onmessage = ({ data }) => {
    busy = false;
    if (data.type === "tools") {
      tools = data.tools;
      $("tool").replaceChildren(...tools.map((t) => new Option(t.name, t.id)));
      $("desc").textContent = tools[0].description;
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

$("tool").onchange = () => {
  $("desc").textContent = tools.find((t) => t.id === $("tool").value).description;
};
$("run").onclick = () => {
  busy = true;
  update();
  $("chain").disabled = true;
  $("status").textContent = "Working…";
  worker.postMessage({ type: "run", tool: $("tool").value, input });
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
