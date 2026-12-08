const has = (b, sig, at = 0) =>
  b.length >= at + sig.length && sig.every((v, i) => b[at + i] === v);

const peNames = {
  0x014c:"x86", 0x8664:"x86-64", 0x01c0:"ARM", 0x01c2:"ARM/Thumb",
  0x01c4:"ARMv7", 0xaa64:"ARM64", 0xa641:"ARM64EC", 0xa64e:"ARM64X",
  0x5032:"RISC-V 32", 0x5064:"RISC-V 64"
};
const elfNames = {
  3:"x86", 62:"x86-64", 40:"ARM", 183:"ARM64", 8:"MIPS",
  20:"PowerPC", 21:"PowerPC64", 22:"IBM S/390", 243:"RISC-V", 258:"LoongArch"
};
const machNames = {
  7:"x86", 12:"ARM", 18:"PowerPC",
  0x01000007:"x86-64", 0x0100000c:"ARM64", 0x01000012:"PowerPC64"
};
const hex4 = b => Array.from(b.slice(0,4)).map(x=>x.toString(16).padStart(2,"0")).join("");
const pack = (format, kind, architecture, evidence, confidence="high", extra={}) => {
  const architectures = Array.isArray(architecture) ? architecture : [architecture];
  return {
    format, kind,
    architecture: architectures.length > 1 ? "Universal / multiple" : architectures[0],
    architectures, evidence, confidence, ...extra
  };
};

function parsePE(b) {
  if (b.length < 64)
    return {arch:"unknown", evidence:"MZ signature; incomplete DOS header", confidence:"low"};
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const p = v.getUint32(0x3c, true);
  if (p + 6 > b.length || !has(b, [0x50,0x45,0,0], p))
    return {arch:"unknown", evidence:"MZ signature; PE header not found in inspected bytes", confidence:"low"};
  const machine = v.getUint16(p + 4, true);
  const arch = peNames[machine] || `unknown PE machine 0x${machine.toString(16)}`;
  const opt = p + 24;
  const magic = opt + 2 <= b.length ? v.getUint16(opt, true) : 0;
  const header = magic === 0x10b ? "PE32" : magic === 0x20b ? "PE32+" : "optional header unavailable";
  return {arch, evidence:`PE signature; COFF machine 0x${machine.toString(16)}; ${header}`, confidence:"high"};
}

function parseELF(b) {
  if (b.length < 20)
    return {arch:"unknown", evidence:"Incomplete ELF header", confidence:"low"};
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const cls = b[4], data = b[5];
  if (![1,2].includes(cls) || ![1,2].includes(data))
    return {arch:"unknown", evidence:"Invalid ELF class or byte-order field", confidence:"low"};
  const machine = v.getUint16(18, data === 1);
  const arch = elfNames[machine] || `unknown ELF machine ${machine}`;
  return {
    arch,
    evidence:`ELF${cls === 2 ? "64" : "32"}; ${data === 1 ? "little" : "big"}-endian; machine ${machine}`,
    confidence:"high"
  };
}

function parseMachO(b) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const magic = hex4(b);
  const fat = {
    cafebabe:{le:false,size:20}, bebafeca:{le:true,size:20},
    cafebabf:{le:false,size:32}, bfbafeca:{le:true,size:32}
  };
  if (fat[magic]) {
    const f = fat[magic];
    if (b.length < 8)
      return {arch:["unknown"], evidence:"Incomplete universal Mach-O header", confidence:"low"};
    const n = v.getUint32(4, f.le);
    if (!n || n > 64 || 8 + n * f.size > b.length)
      return {arch:["unknown"], evidence:"Universal Mach-O architecture table incomplete or invalid", confidence:"low"};
    const list = [];
    for (let i = 0; i < n; i++) {
      const cpu = v.getUint32(8 + i * f.size, f.le);
      const name = machNames[cpu] || `unknown Mach-O CPU 0x${cpu.toString(16)}`;
      if (!list.includes(name)) list.push(name);
    }
    return {arch:list, evidence:`Universal Mach-O; ${n} architecture record(s)`, confidence:"high"};
  }
  const formats = {
    cefaedfe:{le:true,bits:32}, feedface:{le:false,bits:32},
    cffaedfe:{le:true,bits:64}, feedfacf:{le:false,bits:64}
  };
  const f = formats[magic];
  if (!f || b.length < 8)
    return {arch:"unknown", evidence:"Mach-O header incomplete or unrecognized", confidence:"low"};
  const cpu = v.getUint32(4, f.le);
  const arch = machNames[cpu] || `unknown Mach-O CPU 0x${cpu.toString(16)}`;
  return {arch, evidence:`Mach-O ${f.bits}-bit header; CPU type 0x${cpu.toString(16)}`, confidence:"high"};
}

export function detectFile(bytes, filename = "file.bin") {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const ext = filename.toLowerCase().split(".").pop() || "unknown";

  if (has(b, [0x00,0x61,0x73,0x6d])) {
    const valid = b.length >= 8 && b[4] === 1 && b[5] === 0 && b[6] === 0 && b[7] === 0;
    return pack(
      "WebAssembly", "wasm", "wasm32",
      valid ? "WASM magic and version 1" : "WASM magic found; version header needs validation",
      valid ? "high" : "medium",
      {compatibleRuntime:"Browser WebAssembly worker"}
    );
  }

  if (has(b, [0x4d,0x5a])) {
    const p = parsePE(b);
    return pack(p.arch === "unknown" ? "Windows executable candidate" : "Windows PE",
      "pe", p.arch, p.evidence, p.confidence);
  }

  if (has(b, [0x7f,0x45,0x4c,0x46])) {
    const p = parseELF(b);
    return pack("ELF executable", "elf", p.arch, p.evidence, p.confidence);
  }

  if (["cefaedfe","feedface","cffaedfe","feedfacf","cafebabe","bebafeca","cafebabf","bfbafeca"].includes(hex4(b))) {
    const p = parseMachO(b);
    return pack("Mach-O executable", "macho", p.arch, p.evidence, p.confidence);
  }

  const byExt = {
    dmg:pack("Apple disk image candidate","dmg","contained app architecture unknown",
      "DMG extension; architecture is inside the disk image","low",
      {note:"A DMG is a container, not an executable."}),
    msi:pack("Windows installer candidate","msi","unknown","MSI extension; package contents not inspected","low"),
    app:pack("Apple application bundle candidate","app","unknown","APP extension; bundle contents not inspected","low"),
    zip:pack("ZIP archive candidate","zip","multiple / unknown","ZIP extension; archive contents not inspected","low"),
    wasm:pack("Unverified WebAssembly candidate","invalid-wasm","unknown","WASM extension without valid magic bytes","low"),
    exe:pack("Unverified EXE candidate","unknown-exe","unknown","EXE extension without MZ signature","low")
  };
  return byExt[ext] || pack("Unknown file","unknown","unknown","No recognized executable signature","none");
}
