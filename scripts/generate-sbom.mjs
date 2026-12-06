#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const rootDir = process.cwd();
const cargoLockPath = path.join(rootDir, "Cargo.lock");
const npmLockPath = path.join(rootDir, "panel", "ui", "package-lock.json");
const outDir = path.join(rootDir, "dist");
const outFile = path.join(outDir, "liteguard-sbom.cdx.json");

function parseCargoLock(raw) {
  const pkgs = [];
  const blocks = raw.split("[[package]]").slice(1);
  for (const block of blocks) {
    const nameMatch = block.match(/^name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^version\s*=\s*"([^"]+)"/m);
    const srcMatch = block.match(/^source\s*=\s*"([^"]+)"/m);
    if (!nameMatch || !verMatch) continue;
    pkgs.push({
      type: "library",
      name: nameMatch[1],
      version: verMatch[1],
      purl: `pkg:cargo/${encodeURIComponent(nameMatch[1])}@${encodeURIComponent(verMatch[1])}`,
      scope: srcMatch ? "required" : "workspace",
    });
  }
  return pkgs;
}

function parseNpmLock(raw) {
  const parsed = JSON.parse(raw);
  const comps = [];
  const entries = parsed.packages || {};
  for (const [pkgPath, meta] of Object.entries(entries)) {
    if (!pkgPath || !meta || typeof meta !== "object") continue;
    if (!pkgPath.startsWith("node_modules/")) continue;
    const name = pkgPath.replace(/^node_modules\//, "");
    comps.push({
      type: "library",
      name,
      version: meta.version || "0.0.0",
      licenses: meta.license ? [{ license: { id: String(meta.license) } }] : undefined,
      purl: `pkg:npm/${name}@${meta.version || "0.0.0"}`,
    });
  }
  return comps;
}

const cargoComponents = parseCargoLock(fs.readFileSync(cargoLockPath, "utf8"));
const npmComponents = fs.existsSync(npmLockPath)
  ? parseNpmLock(fs.readFileSync(npmLockPath, "utf8"))
  : [];

const sbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    component: {
      type: "application",
      name: "LiteGuard",
      version: "0.3.2",
      licenses: [{ license: { id: "MIT" } }],
    },
  },
  components: [...cargoComponents, ...npmComponents],
};

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outFile, `${JSON.stringify(sbom, null, 2)}\n`, "utf8");
console.log(
  `Generated ${path.relative(rootDir, outFile)} (${cargoComponents.length} cargo + ${npmComponents.length} npm components)`,
);
