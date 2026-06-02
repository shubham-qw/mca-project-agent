const fs = require("fs");
const { isWindows, isLinux, runCommand, runCommandLines } = require("./platform");

// ─── Helpers ────────────────────────────────────────────────────────────────

function readFileTail(filePath, lines = 200) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, "utf8");
    return content.split("\n").filter(Boolean).slice(-lines);
  } catch {
    return [];
  }
}

function parseLevel(line) {
  const l = line.toLowerCase();
  if (/error|fail|denied|invalid|unauthorized|breach|attack|critical|blocked/.test(l)) return "ERROR";
  if (/warn|suspicious|attempt|unknown|unusual|bad|reject/.test(l)) return "WARN";
  return "INFO";
}

function buildEntry(source, message, level = null) {
  return {
    timestamp: new Date().toISOString(),
    source,
    level: level || parseLevel(message),
    message: message.trim(),
  };
}

// ─── Security Logs ──────────────────────────────────────────────────────────

function getSecurityLogs() {
  const logs = [];

  if (isWindows()) {
    // Windows Security Event Log — failed logins, audit events
    const raw = runCommand(
      `powershell -NoProfile -Command "Get-WinEvent -LogName Security -MaxEvents 60 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-List"`
    );
    const blocks = raw.split(/\r?\n\r?\n/).filter((b) => b.includes("Id"));
    for (const block of blocks.slice(0, 30)) {
      const id = (block.match(/Id\s*:\s*(\d+)/) || [])[1];
      const time = (block.match(/TimeCreated\s*:\s*(.+)/) || [])[1];
      const lvl = (block.match(/LevelDisplayName\s*:\s*(.+)/) || [])[1];
      const msg = (block.match(/Message\s*:\s*(.+)/) || [])[1];
      if (!msg) continue;
      // Only security-relevant event IDs
      const secIds = ["4625", "4624", "4648", "4672", "4698", "4720", "4726", "4740", "4771", "4776"];
      if (id && secIds.includes(id)) {
        logs.push({
          timestamp: time ? new Date(time).toISOString() : new Date().toISOString(),
          source: `WinEvent/Security(${id})`,
          level: /fail|error/i.test(lvl || "") ? "ERROR" : "WARN",
          message: msg.trim().slice(0, 200),
        });
      }
    }

    // Windows Defender / antivirus
    const defender = runCommand(
      `powershell -NoProfile -Command "Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 20 -ErrorAction SilentlyContinue | Select-Object TimeCreated,LevelDisplayName,Message | Format-List"`
    );
    const dBlocks = defender.split(/\r?\n\r?\n/).filter((b) => b.includes("Message"));
    for (const block of dBlocks.slice(0, 10)) {
      const msg = (block.match(/Message\s*:\s*(.+)/) || [])[1];
      if (msg) logs.push(buildEntry("WindowsDefender", msg.slice(0, 200)));
    }
  } else {
    // Linux — auth.log / secure
    for (const f of ["/var/log/auth.log", "/var/log/secure"]) {
      const lines = readFileTail(f, 300);
      for (const line of lines) {
        if (
          /fail|error|invalid|refused|denied|attack|break|illegal|disconnect|sudo|su\[|pam_unix.*session/i.test(line)
        ) {
          logs.push(buildEntry(f, line.slice(0, 250)));
        }
      }
    }

    // journalctl security keywords
    const jLines = runCommandLines(
      `journalctl -n 100 --no-pager -q -p warning 2>/dev/null | grep -iE 'fail|denied|invalid|ssh|sudo|auth|login|pam'`
    );
    for (const line of jLines.slice(0, 30)) {
      logs.push(buildEntry("journalctl", line.slice(0, 250)));
    }
  }

  return logs;
}

// ─── System / App Logs ──────────────────────────────────────────────────────

function getSystemLogs() {
  const logs = [];

  if (isWindows()) {
    const raw = runCommand(
      `powershell -NoProfile -Command "Get-WinEvent -LogName System -MaxEvents 50 -ErrorAction SilentlyContinue | Where-Object {$_.LevelDisplayName -in 'Error','Warning'} | Select-Object TimeCreated,LevelDisplayName,Message | Format-List"`
    );
    const blocks = raw.split(/\r?\n\r?\n/).filter((b) => b.includes("Message"));
    for (const block of blocks.slice(0, 20)) {
      const time = (block.match(/TimeCreated\s*:\s*(.+)/) || [])[1];
      const lvl = (block.match(/LevelDisplayName\s*:\s*(.+)/) || [])[1];
      const msg = (block.match(/Message\s*:\s*(.+)/) || [])[1];
      if (msg)
        logs.push({
          timestamp: time ? new Date(time).toISOString() : new Date().toISOString(),
          source: "WinEvent/System",
          level: /error/i.test(lvl || "") ? "ERROR" : "WARN",
          message: msg.trim().slice(0, 200),
        });
    }
  } else {
    // syslog / kern.log
    for (const f of ["/var/log/syslog", "/var/log/messages", "/var/log/kern.log"]) {
      const lines = readFileTail(f, 200);
      for (const line of lines) {
        if (/error|warn|fail|oom|panic|segfault|killed/i.test(line)) {
          logs.push(buildEntry(f, line.slice(0, 250)));
        }
      }
    }

    // journalctl errors
    const jLines = runCommandLines(`journalctl -n 60 --no-pager -q -p err 2>/dev/null`);
    for (const line of jLines.slice(0, 20)) {
      logs.push(buildEntry("journalctl/system", line.slice(0, 250)));
    }
  }

  return logs;
}

// ─── Firewall Logs ──────────────────────────────────────────────────────────

function getFirewallLogs() {
  const logs = [];

  if (isWindows()) {
    const raw = runCommand(
      `powershell -NoProfile -Command "Get-WinEvent -LogName 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' -MaxEvents 30 -ErrorAction SilentlyContinue | Select-Object TimeCreated,LevelDisplayName,Message | Format-List"`
    );
    const blocks = raw.split(/\r?\n\r?\n/).filter((b) => b.includes("Message"));
    for (const block of blocks.slice(0, 15)) {
      const msg = (block.match(/Message\s*:\s*(.+)/) || [])[1];
      if (msg) logs.push(buildEntry("WinFirewall", msg.slice(0, 200)));
    }
  } else {
    // iptables / ufw
    for (const f of ["/var/log/ufw.log", "/var/log/iptables.log", "/var/log/firewall.log"]) {
      const lines = readFileTail(f, 100);
      for (const line of lines) {
        if (/block|drop|reject|deny|dpt=|spt=/i.test(line)) {
          logs.push(buildEntry(f, line.slice(0, 250)));
        }
      }
    }

    // journalctl kernel firewall drops
    const jLines = runCommandLines(
      `journalctl -n 50 --no-pager -q -k 2>/dev/null | grep -iE 'IN=|DROP|REJECT|UFW'`
    );
    for (const line of jLines.slice(0, 20)) {
      logs.push(buildEntry("kernel/firewall", line.slice(0, 250)));
    }
  }

  return logs;
}

// ─── Running Ports ──────────────────────────────────────────────────────────

function getOpenPorts() {
  const ports = [];

  if (isWindows()) {
    const lines = runCommandLines(`netstat -ano`);
    const seen = new Set();
    for (const line of lines) {
      const m = line.match(/(?:TCP|UDP)\s+[\d.:*]+:(\d+)\s+[\d.:*]+\s+(\w+)\s+(\d+)/i);
      if (!m) continue;
      const [, port, state, pid] = m;
      const key = `${port}-${pid}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (["LISTENING", "ESTABLISHED"].includes(state.toUpperCase())) {
        // Try to get process name
        const pname = runCommand(
          `powershell -NoProfile -Command "(Get-Process -Id ${pid} -ErrorAction SilentlyContinue).Name"`
        ).trim();
        ports.push({ port: parseInt(port), state, pid: parseInt(pid), process: pname || "unknown" });
      }
    }
  } else {
    // ss preferred over netstat
    const lines = runCommandLines(`ss -tlnup 2>/dev/null || netstat -tlnup 2>/dev/null`);
    for (const line of lines) {
      // Match port from address like *:22 or 0.0.0.0:80 or :::443
      const m = line.match(/:(\d+)\s/) ;
      if (!m) continue;
      const port = parseInt(m[1]);
      if (isNaN(port) || port === 0) continue;
      // Extract process name
      const proc = (line.match(/users:\(\("([^"]+)"/) || [])[1] || "unknown";
      const state = line.startsWith("LISTEN") || line.includes("LISTEN") ? "LISTENING" : "ESTABLISHED";
      ports.push({ port, state, process: proc });
    }
  }

  // Sort by port, deduplicate
  const seen = new Set();
  return ports
    .filter((p) => {
      const k = `${p.port}-${p.process}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .sort((a, b) => a.port - b.port);
}

module.exports = { getSecurityLogs, getSystemLogs, getFirewallLogs, getOpenPorts };
