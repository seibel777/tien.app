const fs = require("fs");
const path = require("path");
const https = require("https");

const pkg = require("./package.json");

const skip = (process.env.TIEN_SKIP_DOWNLOAD || "").toLowerCase();
if (skip === "1" || skip === "true" || skip === "yes") {
  console.log("[tien] download skipped via TIEN_SKIP_DOWNLOAD");
  process.exit(0);
}

const version = resolveVersion();
const baseUrl = resolveBaseUrl(version);
const asset = resolveAsset(process.platform, process.arch);
if (!asset) {
  console.error(`[tien] unsupported platform: ${process.platform} ${process.arch}`);
  process.exit(1);
}

const binDir = path.join(__dirname, "bin");
const binName = process.platform === "win32" ? "tien.exe" : "tien";
const binPath = path.join(binDir, binName);

fs.mkdirSync(binDir, { recursive: true });

const url = `${baseUrl}/${asset}`;

console.log(`[tien] downloading ${url}`);

download(url, binPath)
  .then(() => {
    if (process.platform !== "win32") {
      fs.chmodSync(binPath, 0o755);
    }
    console.log("[tien] installed", binPath);
  })
  .catch((err) => {
    console.error("[tien] download failed:", err.message);
    process.exit(1);
  });

function resolveVersion() {
  if (process.env.TIEN_VERSION && process.env.TIEN_VERSION.trim() !== "") {
    return process.env.TIEN_VERSION.trim();
  }
  if (pkg.version === "0.0.0") {
    return "latest";
  }
  return `v${pkg.version}`;
}

function resolveBaseUrl(version) {
  if (process.env.TIEN_DOWNLOAD_BASE && process.env.TIEN_DOWNLOAD_BASE.trim() !== "") {
    return process.env.TIEN_DOWNLOAD_BASE.trim();
  }
  if (version === "latest") {
    return "https://github.com/seibel777/tien.app/releases/latest/download";
  }
  return `https://github.com/seibel777/tien.app/releases/download/${version}`;
}

function resolveAsset(platform, arch) {
  if (platform === "linux" && arch === "x64") return "tien_linux_amd64";
  if (platform === "linux" && arch === "arm64") return "tien_linux_arm64";
  if (platform === "darwin" && arch === "x64") return "tien_darwin_amd64";
  if (platform === "darwin" && arch === "arm64") return "tien_darwin_arm64";
  if (platform === "win32" && arch === "x64") return "tien_windows_amd64.exe";
  return "";
}

function download(url, destPath, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) {
      reject(new Error("too many redirects"));
      return;
    }

    const request = https.get(url, (res) => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        resolve(download(res.headers.location, destPath, redirects + 1));
        return;
      }
      if (status !== 200) {
        res.resume();
        reject(new Error(`unexpected status ${status}`));
        return;
      }

      const file = fs.createWriteStream(destPath);
      res.pipe(file);
      file.on("finish", () => {
        file.close(resolve);
      });
      file.on("error", (err) => {
        file.close(() => {
          fs.unlink(destPath, () => reject(err));
        });
      });
    });

    request.on("error", reject);
  });
}
