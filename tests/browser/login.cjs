/* Sign in to the real application, started in demo mode, with a real browser.
 *
 * The Flask test client does not send the Origin and Referer headers a browser
 * sends, so it cannot notice a header policy that breaks the login form.
 */
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "../..");
const base = "http://127.0.0.1:5000";
const loginUrl = `${base}/auth/login`;

function portInUse() {
  return new Promise(resolve => {
    const socket = net.connect({ host: "127.0.0.1", port: 5000 });
    socket.once("connect", () => { socket.destroy(); resolve(true); });
    socket.once("error", () => resolve(false));
  });
}

async function startDemo(tempRoot) {
  const server = spawn(process.env.PYTHON || "python", ["-m", "scripts.run_demo"], {
    cwd: root,
    env: {
      ...process.env, TMPDIR: tempRoot, TEMP: tempRoot, TMP: tempRoot,
      PYTHONDONTWRITEBYTECODE: "1", PYTHONIOENCODING: "utf-8"
    }
  });
  let output = "";
  let failure = null;
  const closed = new Promise(resolve => server.once("close", resolve));
  server.once("error", error => { failure = error; });
  server.stdout.on("data", chunk => { output += chunk; });
  server.stderr.on("data", chunk => { output += chunk; });
  const demo = {
    log: () => output.replace(/Passphrase: \S+/g, "Passphrase: [hidden]").slice(-2000),
    stop: async () => {
      if (failure) return;
      if (server.exitCode === null) server.kill("SIGINT");
      const timer = setTimeout(() => server.kill("SIGKILL"), 5000);
      await closed;
      clearTimeout(timer);
    }
  };
  for (const deadline = Date.now() + 45000; Date.now() < deadline;) {
    if (failure || server.exitCode !== null) break;
    const passphrase = output.match(/Passphrase: (\S+)\r?\n/);
    if (passphrase && await portInUse()) return { ...demo, passphrase: passphrase[1] };
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  await demo.stop();
  throw new Error(`demo application did not start: ${failure || ""}\n${demo.log()}`);
}

async function removeTempRoot(tempRoot) {
  // Windows can hold the database open briefly after the process ends. A failed
  // cleanup must not hide the test result, so it only prints a warning.
  for (let attempt = 1; ; attempt += 1) {
    try {
      fs.rmSync(tempRoot, { recursive: true, force: true });
      return;
    } catch (error) {
      if (attempt === 20) {
        process.stderr.write(`warning: could not remove ${tempRoot}: ${error.code}\n`);
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 500));
    }
  }
}

async function submitLogin(page, passphrase) {
  await page.fill('input[name="password"]', passphrase);
  const [response] = await Promise.all([
    page.waitForResponse(r => r.url() === loginUrl && r.request().method() === "POST"),
    page.click('button[type="submit"]')
  ]);
  return response;
}

async function checkLogin(browser, passphrase) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));

  await page.goto(`${base}/`);
  assert.equal(page.url(), loginUrl, "the dashboard must require a login");
  assert.equal((await context.request.get(`${base}/api/v1/metrics`)).status(), 401,
    "the API must require a login");

  const rejected = await submitLogin(page, "not-the-demo-passphrase");
  assert.equal(rejected.status(), 401, "a wrong passphrase must reach the credential check and fail");
  await page.getByRole("alert").getByText("Invalid credentials.").waitFor();

  const accepted = await submitLogin(page, passphrase);
  assert.equal(accepted.status(), 303, "the correct passphrase must be accepted");
  assert.equal((await accepted.request().allHeaders()).origin, base, "the form must send its real origin");
  await page.waitForURL(`${base}/`);
  await page.locator('[data-action="logout"]').waitFor();
  assert.equal((await context.request.get(`${base}/api/v1/metrics`)).status(), 200,
    "the session must open the API");

  const session = (await context.cookies()).find(cookie => cookie.name === "mini_siem_session");
  assert.ok(session, "login must set the session cookie");
  assert.equal(session.httpOnly, true, "scripts must not read the session cookie");
  assert.equal(session.sameSite, "Strict", "the session cookie must stay same-site");

  // The indicator turns on only after the authenticated Socket.IO handshake.
  await page.locator("#connection-dot.is-connected").waitFor({ state: "attached" });

  await page.click('[data-action="logout"]');
  await page.waitForURL(loginUrl);
  await page.goto(`${base}/`);
  assert.equal(page.url(), loginUrl, "logout must close the dashboard");

  // Logout must revoke the session on the server, not only clear the cookie.
  const replay = await browser.newContext();
  await replay.addCookies([session]);
  assert.equal((await replay.request.get(`${base}/api/v1/metrics`)).status(), 401,
    "a session cookie saved before logout must not work again");
  assert.deepEqual(pageErrors, [], "pages must not throw script errors");
}

async function main() {
  // Never type test passphrases into an instance this test did not start.
  assert.equal(await portInUse(), false, "port 5000 is in use; close the running Mini-SIEM first");
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "mini-siem-login-test-"));
  let demo;
  let browser;
  try {
    demo = await startDemo(tempRoot);
    browser = await chromium.launch({ headless: true, channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
    await checkLogin(browser, demo.passphrase);
    process.stdout.write("PASS: login, live session and logout work in a real browser.\n");
  } catch (error) {
    if (demo) process.stderr.write(`--- demo application output ---\n${demo.log()}\n`);
    throw error;
  } finally {
    if (browser) await browser.close();
    if (demo) await demo.stop();
    await removeTempRoot(tempRoot);
  }
}

main().catch(error => {
  process.stderr.write(`${error && error.stack || error}\n`);
  process.exitCode = 1;
});
