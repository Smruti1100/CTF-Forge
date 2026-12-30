// Moves bytes between the page and the engine. No processing logic lives here.
import init, { list_tools, Session } from "./pkg/forge_wasm.js";

const CHUNK = 4 * 1024 * 1024;
let lastOutput = null;
const ready = init();

async function run({ tool, params, input }) {
  const session = new Session(tool, JSON.stringify(params));
  let finished = false;
  try {
    for (let at = session.start_offset(); at < input.size; at += CHUNK) {
      const chunk = await input.slice(at, at + CHUNK).arrayBuffer();
      if (!session.update(new Uint8Array(chunk))) break;
      postMessage({ type: "progress", done: Math.min(at + CHUNK, input.size) / input.size });
    }
    finished = true; // finish() consumes the session
    const result = session.finish();
    try {
      const data = result.take_data();
      lastOutput = data === undefined ? input : new Blob([data]);
      return JSON.parse(result.summary);
    } finally {
      result.free();
    }
  } finally {
    if (!finished) session.free();
  }
}

onmessage = async ({ data }) => {
  try {
    await ready;
    if (data.type === "list") postMessage({ type: "tools", tools: JSON.parse(list_tools()) });
    if (data.type === "run") postMessage({ type: "result", ...(await run(data)) });
    if (data.type === "output") postMessage({ type: "output", blob: lastOutput });
  } catch (e) {
    // A trapped WASM instance can't be trusted again.
    const fatal = e instanceof WebAssembly.RuntimeError;
    postMessage({ type: "error", fatal, message: String(e.message || e) });
  }
};
