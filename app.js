import { detectFile } from "./detect.js";
import { runWasmFile } from "./wasm-runner.js";

const $ = selector => document.querySelector(selector);
const fileInput = $("#file");
const runButton = $("#run");
const status = $("#status");
const output = $("#output");

function show(value) { output.textContent = JSON.stringify(value, null, 2); }

function updateNetwork() {
  $("#network").textContent = navigator.onLine ? "Network: online" : "Network: offline";
}
window.addEventListener("online", updateNetwork);
window.addEventListener("offline", updateNetwork);
updateNetwork();

if ("serviceWorker" in navigator && location.protocol === "https:") {
  navigator.serviceWorker.register("./sw.js")
    .then(() => { $("#sw").textContent = "Offline cache: registered"; })
    .catch(error => { $("#sw").textContent = "Offline cache: registration failed"; console.error(error); });
} else {
  $("#sw").textContent = "Offline cache: requires HTTPS";
}

fileInput.addEventListener("change", () => {
  const file = fileInput.files?.[0];
  $("#filename").textContent = file?.name || "None";
  $("#format").textContent = "—";
  if (!file) return;
  status.textContent = "File selected. Ready to inspect.";
  output.textContent = `${file.name}\n${file.size.toLocaleString()} bytes`;
});

runButton.addEventListener("click", async () => {
  const file = fileInput.files?.[0];
  if (!file) {
    status.textContent = "Choose a file first.";
    return;
  }
  runButton.disabled = true;
  status.textContent = "Inspecting locally…";
  try {
    const bytes = new Uint8Array(await file.slice(0, 4096).arrayBuffer());
    const detected = detectFile(bytes, file.name);
    $("#format").textContent = detected.format;

    if (detected.kind === "wasm") {
      status.textContent = "Running restricted WebAssembly engine…";
      const result = await runWasmFile(file, 2500);
      show({
        filename:file.name,
        size:file.size,
        detected,
        selectedEngine:"Browser WebAssembly worker",
        result,
        fallback:result.success ? null :
          "WASM failed or requires imports. No native execution backend is installed in Offline Edition."
      });
      status.textContent = result.success ? "WebAssembly completed." : "WebAssembly could not run this module.";
    } else {
      const fallback = {
        pe:"Windows EXE detected or suspected. Offline Edition does not provide a Windows emulator.",
        "unknown-exe":"EXE extension found but PE signature was not confirmed.",
        dmg:"DMG files are disk images. Inspecting/mounting them requires a compatible disk-image implementation; native macOS execution is not available in iOS Safari.",
        macho:"Mach-O application binary identified. iOS Safari cannot launch it as a native macOS application.",
        elf:"ELF binary identified. A compatible Linux emulator/runtime would be required.",
        msi:"Windows installer candidate. A Windows environment is required.",
        app:"App bundle candidate. A compatible macOS environment is required.",
        zip:"Archive detected by extension only. Archive extraction is not included in this build.",
        unknown:"No supported executable signature was recognized."
      }[detected.kind] || "No local execution backend supports this format.";
      show({filename:file.name,size:file.size,detected,selectedEngine:null,success:false,fallback});
      status.textContent = "Inspection complete; no compatible local engine.";
    }
  } catch (error) {
    status.textContent = "Inspection error.";
    show({success:false,error:error?.message || String(error)});
  } finally {
    runButton.disabled = false;
  }
});
