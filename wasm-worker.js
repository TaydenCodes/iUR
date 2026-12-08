self.onmessage = async event => {
  try {
    const module = await WebAssembly.compile(event.data.bytes);
    const imports = WebAssembly.Module.imports(module);
    const exports = WebAssembly.Module.exports(module);

    // No WASI or custom imports are supplied in this safe MVP.
    if (imports.length) {
      self.postMessage({
        success:false,
        code:"WASM_IMPORTS_REQUIRED",
        error:"This module requires imports; the restricted iUR runtime supplies none.",
        imports:imports.map(item => `${item.module}.${item.name}`)
      });
      return;
    }

    const instance = await WebAssembly.instantiate(module, {});
    const entryName = ["_start","main"].find(name => typeof instance.exports[name] === "function");
    if (!entryName) {
      self.postMessage({
        success:true, code:"WASM_LOADED_NO_ENTRY",
        message:"Module compiled and instantiated, but no _start or main function was exported.",
        exports:exports.map(item => ({name:item.name,kind:item.kind}))
      });
      return;
    }

    const result = instance.exports[entryName]();
    self.postMessage({
      success:true,
      code:"WASM_EXECUTED",
      entry:entryName,
      returnValue:typeof result === "bigint" ? result.toString() : (result ?? null),
      exports:exports.map(item => ({name:item.name,kind:item.kind}))
    });
  } catch (error) {
    self.postMessage({
      success:false, code:"WASM_EXECUTION_ERROR",
      error:error?.message || String(error)
    });
  }
};
