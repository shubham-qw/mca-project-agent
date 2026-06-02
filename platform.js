const os = require("os");
const { execSync } = require("child_process");

const platform = os.platform(); // 'win32', 'linux', 'darwin'

function isWindows() {
  return platform === "win32";
}

function isLinux() {
  return platform === "linux";
}

function isMac() {
  return platform === "darwin";
}

function getPlatformName() {
  if (isWindows()) return "Windows";
  if (isLinux()) return "Linux";
  if (isMac()) return "macOS";
  return platform;
}

function runCommand(cmd, fallback = "") {
  try {
    return execSync(cmd, { encoding: "utf8", timeout: 8000, stdio: ["pipe", "pipe", "pipe"] });
  } catch {
    return fallback;
  }
}

function runCommandLines(cmd) {
  const out = runCommand(cmd);
  return out
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}

module.exports = { isWindows, isLinux, isMac, getPlatformName, runCommand, runCommandLines };
