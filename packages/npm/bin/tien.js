#!/usr/bin/env node
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const binName = process.platform === "win32" ? "tien.exe" : "tien";
const binPath = path.join(__dirname, binName);

if (!fs.existsSync(binPath)) {
  console.error("[tien] binary not found. Try reinstalling the package.");
  process.exit(1);
}

const result = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (typeof result.status === "number") {
  process.exit(result.status);
}
process.exit(1);
