export function runWasmFile(file, timeoutMs = 2500) {
  return new Promise(async resolve => {
    let worker;
    let finished = false;
    const done = async result => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try { worker?.terminate(); } catch {}
      resolve(result);
    };
    const timer = setTimeout(() => done({
      success:false, code:"WASM_TIMEOUT",
      error:`Execution exceeded ${timeoutMs} ms; worker was terminated.`
    }), timeoutMs);

    try {
      const workerUrl = new URL("./wasm-worker.js", import.meta.url);
      worker = new Worker(workerUrl, { type:"module" });
      worker.onmessage = event => done(event.data);
      worker.onerror = event => done({
        success:false, code:"WASM_WORKER_ERROR", error:event.message || "Worker failed."
      });
      const bytes = await file.arrayBuffer();
      worker.postMessage({ bytes }, [bytes]);
    } catch (error) {
      done({success:false,code:"WASM_START_ERROR",error:error.message || String(error)});
    }
  });
}
