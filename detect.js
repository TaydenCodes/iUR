const has = (b, bytes, offset = 0) =>
  b.length >= offset + bytes.length && bytes.every((v, i) => b[offset + i] === v);

export function detectFile(bytes, filename = "file.bin") {
  const ext = filename.toLowerCase().split(".").pop() || "unknown";
  if (has(bytes, [0x00,0x61,0x73,0x6d])) return { format:"WebAssembly", kind:"wasm", architecture:"wasm32", evidence:"WASM magic bytes" };
  if (has(bytes, [0x4d,0x5a])) return { format:"Windows PE candidate", kind:"pe", architecture:readPEArchitecture(bytes), evidence:"MZ signature" };
  if (has(bytes, [0x7f,0x45,0x4c,0x46])) return { format:"ELF", kind:"elf", architecture:readELFArchitecture(bytes), evidence:"ELF signature" };
  if (has(bytes, [0xcf,0xfa,0xed,0xfe]) || has(bytes,[0xfe,0xed,0xfa,0xcf]) ||
      has(bytes,[0xca,0xfe,0xba,0xbe]) || has(bytes,[0xbe,0xba,0xfe,0xca])) {
    return { format:"Mach-O candidate", kind:"macho", architecture:"inspect header for CPU type", evidence:"Mach-O/fat binary signature" };
  }
  if (has(bytes,[0x78,0x01]) || has(bytes,[0x78,0x9c]) || has(bytes,[0x78,0xda])) {
    // A zlib-like prefix alone is not enough to identify a file format.
  }
  const byExtension = {
    dmg:{format:"Apple disk image candidate",kind:"dmg",architecture:"disk image"},
    msi:{format:"Windows installer candidate",kind:"msi",architecture:"unknown"},
    app:{format:"Application bundle candidate",kind:"app",architecture:"directory/package"},
    zip:{format:"ZIP archive candidate",kind:"zip",architecture:"container"},
    wasm:{format:"Invalid or unrecognized WASM",kind:"invalid-wasm",architecture:"unknown"},
    exe:{format:"Unverified EXE candidate",kind:"unknown-exe",architecture:"unknown"}
  };
  return byExtension[ext] || {format:"Unknown",kind:"unknown",architecture:"unknown",evidence:"No recognized signature"};
}

function readPEArchitecture(b) {
  if (b.length < 64) return "truncated PE header";
  const offset = b[0x3c] | (b[0x3d]<<8) | (b[0x3e]<<16) | (b[0x3f]<<24);
  if (offset < 0 || offset + 6 > b.length || !has(b,[0x50,0x45,0x00,0x00],offset)) return "invalid/truncated PE header";
  const machine = b[offset+4] | (b[offset+5]<<8);
  return ({0x014c:"x86",0x8664:"x86-64",0x01c0:"ARM",0xaa64:"ARM64"})[machine] || `unknown PE machine 0x${machine.toString(16)}`;
}
function readELFArchitecture(b) {
  if (b.length < 20) return "truncated ELF header";
  const endian = b[5] === 2;
  const type = endian ? (b[18]<<8)|b[19] : b[18]|(b[19]<<8);
  return ({3:"x86",62:"x86-64",40:"ARM",183:"ARM64",243:"RISC-V"})[type] || `ELF machine ${type}`;
}
