// All processing runs here, off the UI thread.
import init, { list_tools, run_tool, Inspector } from "./pkg/forge_wasm.js";

const CHUNK = 4 * 1024 * 1024;
const MAX_INPUT = 64 * 1024 * 1024; // matches forge-core
let lastOutput = null;

const ready = init();

async function run({ tool, input }) {
  // File info streams, so it works on files of any size.
  if (tool === "file-info" && input instanceof Blob) {
    const inspector = new Inspector();
    for (let at = 0; at < input.size; at += CHUNK) {
      inspector.update(new Uint8Array(await input.slice(at, at + CHUNK).arrayBuffer()));
    }
    lastOutput = input;
    return { report: JSON.parse(inspector.finish()), preview: "", length: input.size, passthrough: true };
  }
  if (input.size > MAX_INPUT) throw new Error("This tool is limited to 64 MiB of input");
  const result = run_tool(tool, new Uint8Array(await input.arrayBuffer()));
  try {
    lastOutput = new Blob([result.bytes]);
    return JSON.parse(result.summary);
  } finally {
    result.free();
  }
}

onmessage = async ({ data }) => {
  try {
    await ready;
    if (data.type === "list") postMessage({ type: "tools", tools: JSON.parse(list_tools()) });
    if (data.type === "run") postMessage({ type: "result", ...(await run(data)) });
    if (data.type === "output") postMessage({ type: "output", blob: lastOutput });
  } catch (e) {
    postMessage({ type: "error", message: String(e.message || e) });
  }
};
