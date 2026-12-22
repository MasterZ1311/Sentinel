const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const DESKTOP_ROOT = path.resolve(__dirname, "..");
const mainHelpers = require("../src/main.cjs");

test("Electron desktop shell enforces contextIsolation, sandbox, permissions, and no nodeIntegration", () => {
  const mainSrc = fs.readFileSync(path.join(DESKTOP_ROOT, "src/main.cjs"), "utf-8");
  const preloadSrc = fs.readFileSync(path.join(DESKTOP_ROOT, "src/preload.cjs"), "utf-8");

  assert.match(mainSrc, /contextIsolation:\s*true/);
  assert.match(mainSrc, /nodeIntegration:\s*false/);
  assert.match(mainSrc, /sandbox:\s*true/);
  assert.match(mainSrc, /webSecurity:\s*true/);
  assert.match(mainSrc, /setWindowOpenHandler/);
  assert.match(mainSrc, /setPermissionRequestHandler/);
  assert.match(mainSrc, /will-navigate/);
  assert.doesNotMatch(preloadSrc, /ipcRenderer\.send\(/);
  assert.match(preloadSrc, /contextBridge\.exposeInMainWorld\("sentinelDesktop"/);
  assert.match(preloadSrc, /isSafeHttpUrl/);
});

test("Electron main helper functions validate URLs, navigation targets, and venv resolution", () => {
  assert.equal(mainHelpers.isSafeHttpUrl("http://127.0.0.1:8000"), true);
  assert.equal(mainHelpers.isSafeHttpUrl("https://ops.example.com/app"), true);
  assert.equal(mainHelpers.isSafeHttpUrl("javascript:alert(1)"), false);
  assert.equal(mainHelpers.isSafeHttpUrl("file:///etc/passwd"), false);
  assert.equal(mainHelpers.isSafeHttpUrl(""), false);

  assert.equal(
    mainHelpers.normalizeServerUrl("https://ops.example.com:8443/api/v1"),
    "https://ops.example.com:8443"
  );
  assert.throws(() => mainHelpers.normalizeServerUrl("ftp://bad.example"), /Invalid URL scheme/);

  const fakeDist = path.join(DESKTOP_ROOT, "resources", "icon.png");
  const fakeFileUrl = pathToFileURL(fakeDist).href;
  assert.equal(
    mainHelpers.isAllowedNavigationTarget("http://127.0.0.1:8000/incidents/1", "http://127.0.0.1:8000", fakeDist),
    true
  );
  assert.equal(
    mainHelpers.isAllowedNavigationTarget("https://evil.example/phish", "http://127.0.0.1:8000", fakeDist),
    false
  );
  assert.equal(
    mainHelpers.isAllowedNavigationTarget(fakeFileUrl, "http://127.0.0.1:8000", fakeDist),
    true
  );
  assert.equal(
    mainHelpers.isAllowedNavigationTarget("file:///etc/passwd", "http://127.0.0.1:8000", fakeDist),
    false
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-desk-test-"));
  try {
    const venvWin = path.join(tmpDir, ".venv", "Scripts");
    fs.mkdirSync(venvWin, { recursive: true });
    const pyWin = path.join(venvWin, "python.exe");
    fs.writeFileSync(pyWin, "");
    assert.equal(mainHelpers.resolvePythonBin(tmpDir, "win32"), pyWin);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Electron builder configuration includes Windows, macOS, and Linux targets and icons", () => {
  const builderYml = fs.readFileSync(path.join(DESKTOP_ROOT, "electron-builder.yml"), "utf-8");
  assert.match(builderYml, /appId:\s*io\.trivora\.sentinel-pcc/);
  assert.match(builderYml, /target:\s*dmg/);
  assert.match(builderYml, /target:\s*nsis/);
  assert.match(builderYml, /target:\s*AppImage/);

  for (const asset of ["resources/icon.ico", "resources/icon.icns", "resources/icon.png", "resources/tray.png"]) {
    assert.equal(
      fs.existsSync(path.join(DESKTOP_ROOT, asset)),
      true,
      `Missing desktop icon asset: ${asset}`
    );
  }
  assert.match(builderYml, /to:\s*backend\/sentinel_pcc/);
  assert.match(builderYml, /to:\s*backend\/eops/);

  const mainSrc = fs.readFileSync(path.join(DESKTOP_ROOT, "src/main.cjs"), "utf-8");
  assert.match(mainSrc, /const healthy = await probeHealth\(candidate\)/);
});
