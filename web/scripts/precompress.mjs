import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const distDir = path.resolve(import.meta.dirname, "..", "dist");
const compressibleExt = new Set([".js", ".css", ".html", ".svg"]);

function removeIfExists(p) {
  try {
    fs.unlinkSync(p);
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
}

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walk(full));
    } else if (entry.isFile() && compressibleExt.has(path.extname(entry.name))) {
      out.push(full);
    }
  }
  return out;
}

if (!fs.existsSync(distDir)) {
  process.exit(0);
}

for (const file of walk(distDir)) {
  const raw = fs.readFileSync(file);
  if (raw.length < 512) {
    removeIfExists(`${file}.gz`);
    removeIfExists(`${file}.br`);
    continue;
  }

  const gz = zlib.gzipSync(raw, { level: 9 });
  if (gz.length < raw.length) {
    fs.writeFileSync(`${file}.gz`, gz);
  } else {
    removeIfExists(`${file}.gz`);
  }

  const br = zlib.brotliCompressSync(raw, {
    params: {
      [zlib.constants.BROTLI_PARAM_QUALITY]: 11,
      [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length,
    },
  });
  if (br.length < raw.length) {
    fs.writeFileSync(`${file}.br`, br);
  } else {
    removeIfExists(`${file}.br`);
  }
}
