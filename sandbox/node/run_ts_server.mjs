// Trusted harness (ours, not the submission's) for running a Node/TypeScript MCP server inside
// the sandbox. Usage:  node run_ts_server.mjs <server-dir> <entry-source> [out-dir]
//
//   1. Copies the server tree from the read-only <server-dir> into <out-dir> (a tmpfs next to
//      node_modules, so ESM resolution finds the locked dependencies), transpiling .ts/.mts to
//      .js/.mjs with typescript's transpileModule: syntax only, no type checking, nothing from
//      the submission is executed, and none of its npm scripts (build, prepare, ...) run.
//   2. Imports the entry module in THIS process, so the sandbox sees one Node process, not a
//      harness plus a child.
//
// It never starts a subprocess and never follows symlinks.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";

const [serverDir, entryRel, outDir = "/opt/node-deps/app"] = process.argv.slice(2);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "coverage", "__tests__"]);
const SKIP_FILE = /(\.d\.ts|\.test\.[cm]?[jt]s|\.spec\.[cm]?[jt]s|^vitest\.config\..*|^eslint\.config\..*)$/;
const COPY_EXT = new Set([".json", ".js", ".mjs", ".cjs", ".txt", ".md"]);
const MAX_FILE = 5 * 1024 * 1024;

function fail(msg) {
  process.stderr.write(`atp-harness: ${msg}\n`);
  process.exit(70);
}

if (!serverDir || !entryRel) fail("usage: run_ts_server.mjs <server-dir> <entry-source> [out-dir]");

let written = 0;
function walk(dir, rel) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.isSymbolicLink()) continue;
    const src = path.join(dir, ent.name);
    const dst = path.join(rel, ent.name);
    if (ent.isDirectory()) {
      if (!SKIP_DIRS.has(ent.name)) walk(src, dst);
      continue;
    }
    if (!ent.isFile() || SKIP_FILE.test(ent.name) || fs.statSync(src).size > MAX_FILE) continue;
    const ext = path.extname(ent.name);
    if (ext === ".ts" || ext === ".mts") {
      const out = ts.transpileModule(fs.readFileSync(src, "utf8"), {
        fileName: ent.name,
        compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022,
                           sourceMap: false, esModuleInterop: true },
      }).outputText;
      const target = path.join(outDir, dst.replace(/\.ts$/, ".js").replace(/\.mts$/, ".mjs"));
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, out);
      written++;
    } else if (COPY_EXT.has(ext)) {
      const target = path.join(outDir, dst);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.copyFileSync(src, target);
      written++;
    }
  }
}

try {
  walk(serverDir, "");
} catch (err) {
  fail(`could not prepare the server: ${err && err.code ? err.code : "error"}`);
}
const entryOut = path.join(outDir, entryRel.replace(/\.ts$/, ".js").replace(/\.mts$/, ".mjs"));
if (!fs.existsSync(entryOut)) fail(`entry ${entryRel} was not produced (${written} files written)`);

process.argv = [process.argv[0], entryOut];
await import(pathToFileURL(entryOut).href);
