const express = require("express");
const cors = require("cors");
const { getSecurityLogs, getSystemLogs, getFirewallLogs, getOpenPorts } = require("./collectors");
const { getPlatformName } = require("./platform");

const PORT = 4900;
const startTime = Date.now();

function createServer() {
  const app = express();
  app.use(cors());
  app.use(express.json());

  // Request logger (minimal)
  app.use((req, _res, next) => {
    const ts = new Date().toISOString().replace("T", " ").replace(/\..+/, "");
    process.stdout.write(`\x1b[90m  [API] ${ts}  ${req.method} ${req.path}\x1b[0m\n`);
    next();
  });

  // ── GET /api/health ─────────────────────────────────────────────────────
  app.get("/api/health", (_req, res) => {
    res.json({
      status: "ok",
      agent: "security-agent",
      version: "1.0.0",
      platform: getPlatformName(),
      port: PORT,
      uptime_seconds: Math.floor((Date.now() - startTime) / 1000),
      timestamp: new Date().toISOString(),
    });
  });

  // ── GET /api/logs/security ───────────────────────────────────────────────
  app.get("/api/logs/security", (_req, res) => {
    const logs = getSecurityLogs();
    res.json({ count: logs.length, source: "security", logs });
  });

  // ── GET /api/logs/system ─────────────────────────────────────────────────
  app.get("/api/logs/system", (_req, res) => {
    const logs = getSystemLogs();
    res.json({ count: logs.length, source: "system", logs });
  });

  // ── GET /api/logs/firewall ───────────────────────────────────────────────
  app.get("/api/logs/firewall", (_req, res) => {
    const logs = getFirewallLogs();
    res.json({ count: logs.length, source: "firewall", logs });
  });

  // ── GET /api/ports ───────────────────────────────────────────────────────
  app.get("/api/ports", (_req, res) => {
    const ports = getOpenPorts();
    res.json({ count: ports.length, ports });
  });

  // ── GET /api/logs/all ────────────────────────────────────────────────────
  app.get("/api/logs/all", (_req, res) => {
    const security = getSecurityLogs();
    const system   = getSystemLogs();
    const firewall = getFirewallLogs();
    const ports    = getOpenPorts();

    const allLogs = [
      ...security.map((l) => ({ ...l, category: "security" })),
      ...system.map((l)   => ({ ...l, category: "system" })),
      ...firewall.map((l) => ({ ...l, category: "firewall" })),
    ].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    res.json({
      generated_at: new Date().toISOString(),
      platform: getPlatformName(),
      summary: {
        security_events: security.length,
        system_events:   system.length,
        firewall_events: firewall.length,
        open_ports:      ports.length,
        total_logs:      allLogs.length,
      },
      ports,
      logs: allLogs,
    });
  });

  // 404 fallback
  app.use((_req, res) => {
    res.status(404).json({
      error: "Not found",
      available_endpoints: [
        "GET /api/health",
        "GET /api/logs/security",
        "GET /api/logs/system",
        "GET /api/logs/firewall",
        "GET /api/ports",
        "GET /api/logs/all",
      ],
    });
  });

  return app;
}

function startServer(chalk) {
  const app = createServer();
  return new Promise((resolve, reject) => {
    const server = app.listen(PORT, () => {
      resolve(server);
    });
    server.on("error", (err) => {
      if (err.code === "EADDRINUSE") {
        console.error(chalk.red(`\n  ✖  Port ${PORT} is already in use. Kill the process and retry.\n`));
      } else {
        console.error(chalk.red(`\n  ✖  Server error: ${err.message}\n`));
      }
      reject(err);
    });
  });
}

module.exports = { startServer, PORT };
