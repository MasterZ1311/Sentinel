const { spawn } = require("child_process");
const fs = require("fs");
const http = require("http");
const https = require("https");
const path = require("path");
const { pathToFileURL } = require("url");

let electronApi = null;
try {
  const loaded = require("electron");
  if (loaded && typeof loaded === "object" && loaded.app) {
    electronApi = loaded;
  }
} catch {
  electronApi = null;
}

const DEFAULT_SERVER_URL = process.env.SENTINEL_SERVER_URL || "http://127.0.0.1:8000";
let currentServerUrl = DEFAULT_SERVER_URL;
let mainWindow = null;
let tray = null;
let managedBackend = null;
let isQuitting = false;

function isSafeHttpUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function normalizeServerUrl(raw) {
  if (raw === "") return DEFAULT_SERVER_URL;
  if (!isSafeHttpUrl(raw)) {
    throw new Error("Invalid URL scheme");
  }
  return new URL(raw).origin;
}

function resolveBundledDistIndex() {
  const packagedPath = path.join(process.resourcesPath || "", "dashboard-dist", "index.html");
  if (fs.existsSync(packagedPath)) return packagedPath;
  const repoPath = path.resolve(__dirname, "../../dashboard/dist/index.html");
  if (fs.existsSync(repoPath)) return repoPath;
  return null;
}

function resolvePythonBin(repoRoot, platform = process.platform) {
  const venvWin = path.join(repoRoot, ".venv", "Scripts", "python.exe");
  const venvUnix = path.join(repoRoot, ".venv", "bin", "python");
  if (platform === "win32" && fs.existsSync(venvWin)) return venvWin;
  if (platform !== "win32" && fs.existsSync(venvUnix)) return venvUnix;
  return platform === "win32" ? "python" : "python3";
}

function isAllowedNavigationTarget(targetUrl, serverUrl, distIndexPath = resolveBundledDistIndex()) {
  if (typeof targetUrl !== "string" || !targetUrl.trim()) return false;
  if (targetUrl.startsWith("file://")) {
    if (!distIndexPath) return false;
    try {
      const allowedFileUrl = pathToFileURL(path.resolve(distIndexPath)).href;
      const requested = new URL(targetUrl);
      const normalizedReq = `${requested.protocol}//${requested.pathname}`.toLowerCase();
      const allowedParsed = new URL(allowedFileUrl);
      const normalizedAllowed = `${allowedParsed.protocol}//${allowedParsed.pathname}`.toLowerCase();
      return normalizedReq === normalizedAllowed;
    } catch {
      return false;
    }
  }
  try {
    const allowedOrigin = new URL(serverUrl).origin;
    return new URL(targetUrl).origin === allowedOrigin;
  } catch {
    return false;
  }
}

function probeHealth(serverUrl) {
  return new Promise((resolve) => {
    try {
      const target = new URL("/health", serverUrl);
      const mod = target.protocol === "https:" ? https : http;
      const req = mod.get(target, { timeout: 1200 }, (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      });
      req.on("error", () => resolve(false));
      req.on("timeout", () => {
        req.destroy();
        resolve(false);
      });
    } catch {
      resolve(false);
    }
  });
}

function startDesktopRuntime() {
  if (!electronApi) return;
  const { app, BrowserWindow, Menu, Tray, ipcMain, nativeImage, session, shell } = electronApi;

  function maybeSpawnLocalBackend() {
    if (process.env.SENTINEL_NO_AUTO_BACKEND === "1") return;
    const repoRoot = path.resolve(__dirname, "../..");
    const packagedBackendRoot = path.join(process.resourcesPath || "", "backend");
    const backendCwd = fs.existsSync(path.join(repoRoot, "sentinel_pcc"))
      ? repoRoot
      : fs.existsSync(path.join(packagedBackendRoot, "sentinel_pcc"))
      ? packagedBackendRoot
      : process.cwd();
    const pythonBin = resolvePythonBin(repoRoot, process.platform);
    const env = {
      ...process.env,
      PYTHONPATH: process.env.PYTHONPATH
        ? `${backendCwd}${path.delimiter}${process.env.PYTHONPATH}`
        : backendCwd,
      SENTINEL_ENV: process.env.SENTINEL_ENV || "sandbox",
      SENTINEL_LLM_PROVIDER: process.env.SENTINEL_LLM_PROVIDER || "deterministic",
      SENTINEL_SANDBOX_MODE: process.env.SENTINEL_SANDBOX_MODE || "memory",
      SENTINEL_LEDGER_PATH:
        process.env.SENTINEL_LEDGER_PATH || path.join(app.getPath("userData"), "poem_ledger.db"),
    };
    try {
      const logPath = path.join(app.getPath("userData"), "backend.log");
      const outFd = fs.openSync(logPath, "a");
      managedBackend = spawn(
        pythonBin,
        ["-m", "uvicorn", "sentinel_pcc.app:app", "--host", "127.0.0.1", "--port", "8000"],
        {
          cwd: backendCwd,
          env,
          stdio: ["ignore", outFd, outFd],
        }
      );
      fs.closeSync(outFd);
      managedBackend.on("error", (err) => {
        try {
          fs.appendFileSync(logPath, `\n[desktop] backend spawn error: ${err.message}\n`);
        } catch {
          // ignore logging failure
        }
        managedBackend = null;
      });
    } catch {
      managedBackend = null;
    }
  }

  async function loadConsole(win) {
    const healthy = await probeHealth(currentServerUrl);
    if (healthy) {
      await win.loadURL(currentServerUrl);
      return;
    }
    const distIndex = resolveBundledDistIndex();
    if (distIndex) {
      await win.loadFile(distIndex);
      return;
    }
    await win.loadURL(currentServerUrl);
  }

  function buildAppMenu() {
    const template = [
      ...(process.platform === "darwin"
        ? [
            {
              label: app.name,
              submenu: [
                { role: "about" },
                { type: "separator" },
                { role: "services" },
                { type: "separator" },
                { role: "hide" },
                { role: "hideOthers" },
                { role: "unhide" },
                { type: "separator" },
                { role: "quit" },
              ],
            },
          ]
        : []),
      {
        label: "File",
        submenu: [
          {
            label: "Reconnect Control Plane",
            accelerator: "CmdOrCtrl+R",
            click: () => {
              if (mainWindow) void loadConsole(mainWindow);
            },
          },
          { type: "separator" },
          process.platform === "darwin" ? { role: "close" } : { role: "quit" },
        ],
      },
      {
        label: "Edit",
        submenu: [
          { role: "undo" },
          { role: "redo" },
          { type: "separator" },
          { role: "cut" },
          { role: "copy" },
          { role: "paste" },
          { role: "selectAll" },
        ],
      },
      {
        label: "View",
        submenu: [
          {
            label: "Command Palette",
            accelerator: "CmdOrCtrl+K",
            click: () => mainWindow?.webContents.send("sentinel:command-palette"),
          },
          { type: "separator" },
          { role: "resetZoom" },
          { role: "zoomIn" },
          { role: "zoomOut" },
          { type: "separator" },
          { role: "togglefullscreen" },
          { role: "toggleDevTools" },
        ],
      },
    ];
    Menu.setApplicationMenu(Menu.buildFromTemplate(template));
  }

  function createTray() {
    const trayPath = path.resolve(__dirname, "../resources/tray.png");
    if (!fs.existsSync(trayPath)) return;
    const icon = nativeImage.createFromPath(trayPath).resize({ width: 16, height: 16 });
    tray = new Tray(icon);
    tray.setToolTip("Sentinel-PCC Operations Console");
    tray.setContextMenu(
      Menu.buildFromTemplate([
        {
          label: "Open Sentinel-PCC Console",
          click: () => {
            mainWindow?.show();
            mainWindow?.focus();
          },
        },
        {
          label: "Open in System Browser",
          click: () => {
            if (isSafeHttpUrl(currentServerUrl)) {
              void shell.openExternal(currentServerUrl);
            }
          },
        },
        { type: "separator" },
        {
          label: "Quit Sentinel-PCC",
          click: () => {
            isQuitting = true;
            app.quit();
          },
        },
      ])
    );
    tray.on("click", () => {
      mainWindow?.show();
      mainWindow?.focus();
    });
  }

  function createWindow() {
    const winIcon = path.resolve(__dirname, "../resources/icon.png");
    mainWindow = new BrowserWindow({
      width: 1400,
      height: 900,
      minWidth: 960,
      minHeight: 640,
      backgroundColor: "#0F1B2A",
      icon: fs.existsSync(winIcon) ? winIcon : undefined,
      titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
      show: false,
      webPreferences: {
        preload: path.join(__dirname, "preload.cjs"),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        webSecurity: true,
      },
    });

    mainWindow.webContents.setWindowOpenHandler(({ url }) => {
      if (isSafeHttpUrl(url)) {
        void shell.openExternal(url);
      }
      return { action: "deny" };
    });

    mainWindow.webContents.on("will-navigate", (event, targetUrl) => {
      if (!isAllowedNavigationTarget(targetUrl, currentServerUrl)) {
        event.preventDefault();
      }
    });

    mainWindow.once("ready-to-show", () => {
      mainWindow?.show();
    });

    mainWindow.on("close", (event) => {
      if (!isQuitting && tray) {
        event.preventDefault();
        mainWindow?.hide();
      }
    });

    mainWindow.on("closed", () => {
      mainWindow = null;
    });

    void loadConsole(mainWindow);
  }

  ipcMain.handle("sentinel:get-server-url", () => currentServerUrl);
  ipcMain.handle("sentinel:set-server-url", async (_event, nextUrl) => {
    const candidate = normalizeServerUrl(nextUrl);
    const healthy = await probeHealth(candidate);
    if (!healthy) {
      throw new Error(`Control plane unreachable at ${candidate}`);
    }
    currentServerUrl = candidate;
    if (mainWindow) {
      await mainWindow.loadURL(currentServerUrl);
    }
    return currentServerUrl;
  });
  ipcMain.handle("sentinel:open-external", async (_event, url) => {
    if (!isSafeHttpUrl(url)) throw new Error("Blocked non-HTTP(S) URL");
    await shell.openExternal(url);
  });

  app.whenReady().then(async () => {
    if (session?.defaultSession?.setPermissionRequestHandler) {
      session.defaultSession.setPermissionRequestHandler((_wc, _perm, callback) => callback(false));
    }
    const alreadyUp = await probeHealth(currentServerUrl);
    if (!alreadyUp) {
      maybeSpawnLocalBackend();
      for (let i = 0; i < 40; i += 1) {
        if (await probeHealth(currentServerUrl)) break;
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    buildAppMenu();
    createTray();
    createWindow();
  });

  app.on("before-quit", () => {
    isQuitting = true;
    if (managedBackend && !managedBackend.killed) {
      managedBackend.kill();
      managedBackend = null;
    }
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") {
      app.quit();
    }
  });

  app.on("activate", () => {
    if (!mainWindow) {
      createWindow();
    } else {
      mainWindow.show();
    }
  });
}

if (electronApi) {
  startDesktopRuntime();
}

module.exports = {
  isSafeHttpUrl,
  normalizeServerUrl,
  resolveBundledDistIndex,
  resolvePythonBin,
  isAllowedNavigationTarget,
};
