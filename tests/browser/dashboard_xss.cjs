/* Execute the production dashboard inline JavaScript in Chromium with controlled API/socket data. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../..");
const source = fs.readFileSync(path.join(root, "app/templates/dashboard.html"), "utf8");
const inline = [...source.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
  .find(match => /\bnonce=/.test(match[1]));
assert.ok(inline, "production nonce-bearing dashboard script must exist");

const payload = `"><img src=x onerror="window.__xss=1"><svg onload="window.__xss=2"></svg><script>window.__xss=3</script>`;
const scriptTag = `<script>${inline[2]}</script>`;
const prelude = `<script>
window.__xss = 0;
window.__socketHandlers = Object.create(null);
window.io = function () {
  return {
    on: function (name, handler) { window.__socketHandlers[name] = handler; return this; },
    emit: function () { return this; },
    connect: function () { return this; },
    disconnect: function () { return this; }
  };
};
window.Chart = class {
  constructor(_context, config) {
    this.data = config && config.data ? config.data : { labels: [], datasets: [{ data: [] }] };
    this.options = config && config.options ? config.options : {};
  }
  update() {}
  destroy() {}
};
window.Chart.defaults = { font: {}, plugins: { legend: { labels: {} } } };
HTMLCanvasElement.prototype.getContext = function () { return {}; };
window.alert = function () {};
window.confirm = function () { return true; };
window.fetch = async function (input) {
  const url = String(input);
  let data = {};
  if (url.includes("/api/v1/siem/processes/1/details")) {
    data = {
      process: {
        process_name: PAYLOAD, pid: 123, username: PAYLOAD,
        start_time: "2026-12-28T10:00:00", end_time: null,
        duration_seconds: 5, peak_cpu_percent: 1, peak_memory_percent: 2
      },
      unique_ips: [PAYLOAD], unique_ports: [443], protocols: [PAYLOAD],
      connections: [{
        remote_ip: PAYLOAD, remote_port: 443, protocol: PAYLOAD,
        first_seen: "2026-12-28T10:00:00", last_seen: "2026-12-28T10:00:01",
        bytes_sent: 1, bytes_received: 2
      }]
    };
  } else if (url.includes("/api/v1/siem/files/1/details")) {
    data = {
      event: {
        file_path: PAYLOAD, operation: PAYLOAD, timestamp: "2026-12-28T10:00:00",
        user: PAYLOAD, file_size_before: 1, file_size_after: 2,
        hash_before: PAYLOAD, hash_after: PAYLOAD
      },
      related_process: {process_name: PAYLOAD, pid: 123, is_active: true},
      related_network: [{remote_ip: PAYLOAD, remote_port: 443, protocol: PAYLOAD}]
    };
  } else if (url.includes("/api/v1/hardware")) {
    data = {
      cpu_brand: PAYLOAD, cpu_arch: PAYLOAD, cpu_physical_cores: 8,
      cpu_logical_cores: 16, cpu_freq_max_mhz: 4200, ram_total_gb: 32,
      swap_total_gb: 8, os_name: PAYLOAD, os_release: PAYLOAD,
      hostname: PAYLOAD, python_version: PAYLOAD, boot_time: PAYLOAD,
      net_interfaces: [{name: PAYLOAD, ipv4: PAYLOAD, ipv6: PAYLOAD, mac: PAYLOAD, is_up: true, speed_mb: 1000}],
      disks: [{device: PAYLOAD, fstype: PAYLOAD, mountpoint: PAYLOAD, percent: 40, total_gb: 100, used_gb: 40}]
    };
  } else if (url.includes("/api/v1/siem/processes/list")) {
    data = {page: 1, pages: 1, total: 1, items: [{
      id: 1, process_name: PAYLOAD, name: PAYLOAD, pid: 123,
      start_time: "2026-12-28T10:00:00", end_time: null,
      duration_seconds: 5, total_bytes_sent: 1, total_bytes_received: 2,
      connections_count: 1, username: PAYLOAD
    }]};
  } else if (url.includes("/api/v1/siem/files/list")) {
    data = {page: 1, pages: 1, total: 1, items: [{
      id: 1, timestamp: "2026-12-28T10:00:00", process_name: PAYLOAD,
      pid: 123, operation: PAYLOAD, file_path: PAYLOAD, user: PAYLOAD
    }]};
  } else if (url.includes("/api/v1/siem/threads/inspector")) {
    data = [{name: PAYLOAD, running: true, running_time_seconds: 1,
      last_activity_seconds_ago: 1, updates: 1, last_error: {message: PAYLOAD}}];
  } else if (url.includes("/api/v1/siem/dashboard/widgets")) {
    data = {
      recent_process_events: [{process_name: PAYLOAD, pid: 123, is_active: true}],
      recent_file_events: [{operation: "write", file_path: PAYLOAD}],
      top_network_processes: [{process_name: PAYLOAD, pid: 123, total_bytes_sent: 1, total_bytes_received: 2}],
      most_active_files: [{file_path: PAYLOAD, event_count: 1}],
      database_stats: {}
    };
  } else if (url.includes("/api/v1/network/mac/interfaces")) {
    data = {interfaces: {[PAYLOAD]: PAYLOAD}};
  } else if (url.includes("/api/v1/network/mac/blacklist")) {
    data = [];
  } else if (url.includes("/api/v1/security/suspicious")
      || url.includes("/api/v1/security/blacklist")
      || url.includes("/api/v1/security/whitelist")) {
    data = [PAYLOAD];
  } else if (url.includes("/auth/csrf")) {
    data = {csrf_token: "test-token"};
  }
  return {ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data)};
};
</script>`;
const payloadLiteral = JSON.stringify(payload).replace(/</g, "\\u003c");
const preparedPrelude = prelude.replaceAll("PAYLOAD", payloadLiteral);

async function main() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));

  const html = source
    .replace(/<script\b[^>]*\bsrc=[^>]*><\/script>/gi, "")
    .replace(/<link\b[^>]*>/gi, "")
    .replace(/\{\{\s*url_for\('static',\s*filename='dashboard\.css'\)\s*\}\}/g, "/dashboard.css")
    .replaceAll("{{ csp_nonce }}", "browser-test-nonce");
  const productionScriptTag = `<script nonce="browser-test-nonce">${inline[2]}</script>`;
  const testHtml = html.replace(productionScriptTag, preparedPrelude + scriptTag);
  await page.setContent(testHtml, { waitUntil: "load" });
  await page.waitForTimeout(100);

  await page.evaluate(payloadValue => {
    const handlers = window.__socketHandlers;
    if (!handlers.logs_response || !handlers.alerts_update
        || !handlers.connections_response || !handlers.processes_response
        || !handlers.network_update || !handlers.threads_update) {
      throw new Error("Expected production Socket.IO handlers were not registered");
    }
    handlers.logs_response({logs: [{
      timestamp: payloadValue, level: payloadValue, category: payloadValue,
      thread: payloadValue, message: payloadValue
    }]});
    handlers.alerts_update({count: 1, alerts: [{
      title: payloadValue, type: payloadValue, severity: payloadValue,
      description: payloadValue, timestamp: payloadValue, source_ip: payloadValue
    }]});
    handlers.connections_response({connections: [{
      protocol: payloadValue, local_ip: payloadValue, local_port: 1,
      remote_ip: payloadValue, remote_port: 443, status: payloadValue,
      process: payloadValue
    }]});
    handlers.processes_response({processes: [{
      name: payloadValue, pid: payloadValue, status: payloadValue,
      cpu_percent: 1, memory_percent: 1, net_recv_kb: 1,
      net_sent_kb: 1, net_total_kb: 2
    }]});
    handlers.network_update({
      connection_count: 1,
      top_ips: {[payloadValue]: 1},
      top_ports: {[payloadValue]: 1},
      top_protocols: {[payloadValue]: 1}
    });
    handlers.threads_update({
      [payloadValue]: {running: true, updates: 1, last_update: 1}
    });

    window.loadHardwareInfo();
    window.phLoadTable();
    window.faLoadTable();
    window.tiLoadCards();
    window.loadDashboardWidgets();
    window.loadMacAddresses();
    window.loadSuspicious();
    window.loadBlacklist();
    window.loadWhitelist();
    window.phShowDetails(1);
    window.faShowDetails(1);
  }, payload);

  await page.waitForTimeout(300);
  const result = await page.evaluate(() => {
    const targets = [
      "log-console", "alerts-mini", "security-alerts", "alert-type-stats",
      "connections-table", "processes-table", "top-ips", "top-ports",
      "top-protocols", "thread-list-mini", "thread-cards", "hw-cpu",
      "hw-os", "hw-net", "hw-disks", "ph-table", "fa-table", "ti-cards",
      "w-recent-processes", "w-recent-files", "w-top-network",
      "w-active-files", "mac-interfaces-table", "suspicious-items",
      "blacklist-items", "whitelist-items", "ph-modal-body", "fa-modal-body"
    ];
    const elements = targets.map(id => document.getElementById(id)).filter(Boolean);
    return {
      xss: window.__xss,
      missingTargets: targets.filter(id => !document.getElementById(id)),
      injectedElements: elements.reduce((count, el) =>
        count + el.querySelectorAll("img,svg,iframe,object,[onerror],[onload]").length, 0),
      logText: document.getElementById("log-console")?.textContent || "",
      alertText: document.getElementById("security-alerts")?.textContent || "",
      fileText: document.getElementById("fa-table")?.textContent || "",
      hardwareText: document.getElementById("hw-os")?.textContent || "",
      processModalText: document.getElementById("ph-modal-body")?.textContent || "",
      fileModalText: document.getElementById("fa-modal-body")?.textContent || ""
    };
  });

  // Stored times are UTC without an offset. 00:30 does not exist in Santiago on this
  // date (DST starts), so parsing it as local time would display the wrong hour.
  const utcPage = await browser.newPage({ timezoneId: "America/Santiago" });
  await utcPage.setContent("<!doctype html><title>UTC</title>");
  const formatter = source.match(/function fmtTime\(iso\)\{[\s\S]*?\n\}/);
  assert.ok(formatter, "dashboard time formatter must exist");
  const times = await utcPage.evaluate(code => {
    const format = new Function(`${code}; return fmtTime;`)();
    return [
      "2026-09-06T00:30:00", "2026-12-28T10:00:00.123456",
      "2026-12-28T10:00:00Z", "2026-12-28T10:00:00-03:00", null
    ].map(format);
  }, formatter[0]);

  await browser.close();
  assert.deepEqual(result.missingTargets, [], "all expected dashboard targets should exist");
  assert.equal(result.xss, 0, "untrusted payload must not execute");
  assert.equal(result.injectedElements, 0, "untrusted payload must not create executable HTML elements");
  for (const value of [
    result.logText, result.alertText, result.fileText, result.hardwareText,
    result.processModalText, result.fileModalText
  ]) {
    assert.ok(value.includes(payload), "payload should remain visible as inert text");
  }
  assert.deepEqual(times, [
    "06/09/2026, 00:30:00 UTC", "28/12/2026, 10:00:00 UTC",
    "28/12/2026, 10:00:00 UTC", "28/12/2026, 13:00:00 UTC", "—"
  ], "history times must be shown in UTC and say so");
  assert.deepEqual(pageErrors, [], "dashboard script should not throw during browser execution");
  process.stdout.write("PASS: production dashboard JavaScript rendered hostile API/socket payloads as inert text in Chromium.\\n");
}

main().catch(error => {
  process.stderr.write(String(error && error.stack || error) + "\\n");
  process.exitCode = 1;
});
