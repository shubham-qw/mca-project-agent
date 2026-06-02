const chalk = require("chalk");
const Table = require("cli-table3");
const figlet = require("figlet");

// ─── Banner ──────────────────────────────────────────────────────────────────

function printBanner(platform) {
  try {
    const banner = figlet.textSync("SecAgent", { font: "Slant" });
    console.log(chalk.red(banner));
  } catch {
    console.log(chalk.red.bold("=== SECURITY AGENT ==="));
  }
  console.log(chalk.gray("  Cross-platform security log monitor"));
  console.log(chalk.gray(`  Platform : ${chalk.white(platform)}`));
  console.log(chalk.gray(`  Port     : ${chalk.white(4900)}`));
  console.log(chalk.gray(`  Time     : ${chalk.white(new Date().toLocaleString())}`));
  console.log(chalk.red("─".repeat(60)));
}

// ─── Level badge ─────────────────────────────────────────────────────────────

function badge(level) {
  switch (level) {
    case "ERROR":  return chalk.bgRed.white.bold(" ERR ");
    case "WARN":   return chalk.bgYellow.black.bold(" WRN ");
    default:       return chalk.bgGray.white(" INF ");
  }
}

// ─── Section header ──────────────────────────────────────────────────────────

function sectionHeader(title, icon = "◈") {
  console.log("\n" + chalk.cyan.bold(`${icon}  ${title}`));
  console.log(chalk.cyan("─".repeat(60)));
}

// ─── Print log entries ───────────────────────────────────────────────────────

function printLogs(entries, limit = 20) {
  if (!entries.length) {
    console.log(chalk.gray("  (no entries found — may need elevated privileges)"));
    return;
  }

  // Sort: errors first, then warn
  const sorted = [...entries].sort((a, b) => {
    const rank = { ERROR: 0, WARN: 1, INFO: 2 };
    return (rank[a.level] ?? 2) - (rank[b.level] ?? 2);
  });

  for (const e of sorted.slice(0, limit)) {
    const ts = chalk.gray(e.timestamp.replace("T", " ").replace(/\..+/, ""));
    const src = chalk.blue(`[${e.source.split("/").pop()}]`);
    const msg = e.level === "ERROR"
      ? chalk.red(e.message)
      : e.level === "WARN"
      ? chalk.yellow(e.message)
      : chalk.white(e.message);

    console.log(`  ${badge(e.level)} ${ts} ${src}`);
    console.log(`       ${msg}`);
  }

  if (entries.length > limit) {
    console.log(chalk.gray(`\n  ... and ${entries.length - limit} more (use API for full list)`));
  }
}

// ─── Print ports table ───────────────────────────────────────────────────────

function printPorts(ports) {
  if (!ports.length) {
    console.log(chalk.gray("  (no open ports detected)"));
    return;
  }

  const table = new Table({
    head: [
      chalk.cyan("Port"),
      chalk.cyan("State"),
      chalk.cyan("Process"),
      chalk.cyan("Risk"),
    ],
    colWidths: [8, 14, 22, 16],
    style: { border: ["gray"], head: [] },
  });

  const riskyPorts = new Set([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]);

  for (const p of ports) {
    const riskLabel = riskyPorts.has(p.port)
      ? chalk.yellow("⚠ known")
      : chalk.green("✓ ok");

    table.push([
      chalk.white(p.port),
      p.state === "LISTENING" ? chalk.green(p.state) : chalk.gray(p.state),
      chalk.blue(p.process),
      riskLabel,
    ]);
  }

  console.log(table.toString());
}

// ─── Print API info ───────────────────────────────────────────────────────────

function printApiInfo() {
  sectionHeader("REST API Endpoints", "⬡");

  const endpoints = [
    ["GET", "/api/health",          "Agent health & uptime"],
    ["GET", "/api/logs/security",   "Security logs (auth, logins, firewall)"],
    ["GET", "/api/logs/system",     "System error & warning logs"],
    ["GET", "/api/logs/firewall",   "Firewall block/drop events"],
    ["GET", "/api/ports",           "Open/listening ports"],
    ["GET", "/api/logs/all",        "All logs combined + ports"],
  ];

  const table = new Table({
    head: [chalk.cyan("Method"), chalk.cyan("Endpoint"), chalk.cyan("Description")],
    colWidths: [8, 26, 36],
    style: { border: ["gray"], head: [] },
  });

  for (const [method, path, desc] of endpoints) {
    table.push([chalk.green(method), chalk.white(path), chalk.gray(desc)]);
  }

  console.log(table.toString());
  console.log(chalk.gray(`\n  Base URL: ${chalk.white("http://localhost:4900")}`));
  console.log(chalk.gray(`  Example : ${chalk.white("curl http://localhost:4900/api/logs/all")}`));
}

// ─── Print summary bar ────────────────────────────────────────────────────────

function printSummary(secCount, sysCount, fwCount, portCount) {
  sectionHeader("Summary", "◎");

  console.log(
    `  ${chalk.red("Security events")} : ${chalk.white(secCount)}` +
    `   ${chalk.yellow("System warnings")} : ${chalk.white(sysCount)}` +
    `   ${chalk.magenta("Firewall events")} : ${chalk.white(fwCount)}` +
    `   ${chalk.blue("Open ports")} : ${chalk.white(portCount)}`
  );
}

module.exports = { printBanner, printLogs, printPorts, printApiInfo, printSummary, sectionHeader };
