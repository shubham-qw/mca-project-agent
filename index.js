#!/usr/bin/env node

"use strict";

const chalk       = require("chalk");
const { getPlatformName }                                   = require("./platform");
const { getSecurityLogs, getSystemLogs, getFirewallLogs, getOpenPorts } = require("./collectors");
const { printBanner, printLogs, printPorts, printApiInfo, printSummary, sectionHeader } = require("./display");
const { startServer, PORT }                                 = require("./server");

// ─── Parse CLI flags ─────────────────────────────────────────────────────────
const args    = process.argv.slice(2);
const verbose = args.includes("--verbose") || args.includes("-v");
const noApi   = args.includes("--no-api");
const helpFlag= args.includes("--help") || args.includes("-h");

if (helpFlag) {
  console.log(`
  ${chalk.bold("security-agent")} — Cross-platform security log monitor

  ${chalk.cyan("Usage:")}
    node src/index.js [options]

  ${chalk.cyan("Options:")}
    --verbose, -v    Show more log entries (50 vs default 15)
    --no-api         Scan only, do not start the REST API server
    --help, -h       Show this help

  ${chalk.cyan("API Endpoints (default port 4900):")}
    GET /api/health
    GET /api/logs/security
    GET /api/logs/system
    GET /api/logs/firewall
    GET /api/ports
    GET /api/logs/all
`);
  process.exit(0);
}

// ─── Main ────────────────────────────────────────────────────────────────────

async function main() {
  console.clear();
  printBanner(getPlatformName());

  // ── Collect all data ────────────────────────────────────────────────────
  console.log(chalk.gray("\n  Collecting logs…"));

  const [secLogs, sysLogs, fwLogs, ports] = await Promise.all([
    Promise.resolve(getSecurityLogs()),
    Promise.resolve(getSystemLogs()),
    Promise.resolve(getFirewallLogs()),
    Promise.resolve(getOpenPorts()),
  ]);

  const limit = verbose ? 50 : 15;

  // ── Security logs ───────────────────────────────────────────────────────
  sectionHeader("Security Logs  (auth · logins · sudo · SSH)", "🔐");
  printLogs(secLogs, limit);

  // ── System logs ─────────────────────────────────────────────────────────
  sectionHeader("System Logs  (errors · warnings · kernel)", "⚙");
  printLogs(sysLogs, limit);

  // ── Firewall logs ────────────────────────────────────────────────────────
  sectionHeader("Firewall Logs  (drops · blocks · rejects)", "🛡");
  printLogs(fwLogs, limit);

  // ── Open ports ───────────────────────────────────────────────────────────
  sectionHeader("Open / Listening Ports", "🔌");
  printPorts(ports);

  // ── Summary ──────────────────────────────────────────────────────────────
  printSummary(secLogs.length, sysLogs.length, fwLogs.length, ports.length);

  // ── Start API server ─────────────────────────────────────────────────────
  if (!noApi) {
    printApiInfo();

    try {
      await startServer(chalk);
      console.log(
        chalk.green.bold(`\n  ✔  API server listening on `) +
        chalk.white.bold(`http://localhost:${PORT}`) +
        chalk.green.bold(`  (Ctrl+C to stop)`)
      );
      console.log(chalk.red("─".repeat(60)));

      // Keep process alive; re-print a heartbeat every 5 min
      setInterval(() => {
        const ts = new Date().toLocaleTimeString();
        process.stdout.write(chalk.gray(`  [${ts}] agent alive — port ${PORT}\n`));
      }, 5 * 60 * 1000);

    } catch {
      process.exit(1);
    }
  } else {
    console.log(chalk.gray("\n  API server skipped (--no-api flag).\n"));
  }
}

main().catch((err) => {
  console.error(chalk.red("Fatal error:"), err.message);
  process.exit(1);
});
