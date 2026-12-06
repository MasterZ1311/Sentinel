const { contextBridge, ipcRenderer } = require("electron");

function isSafeHttpUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return false;
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

contextBridge.exposeInMainWorld("sentinelDesktop", {
  isDesktop: true,
  platform: process.platform,
  version: process.env.npm_package_version || "0.1.0",
  serverUrl: process.env.SENTINEL_SERVER_URL || "http://127.0.0.1:8000",
  getServerUrl: () => ipcRenderer.invoke("sentinel:get-server-url"),
  setServerUrl: (url) => {
    if (url !== "" && !isSafeHttpUrl(url)) {
      return Promise.reject(new Error("Invalid server URL: only http/https allowed"));
    }
    return ipcRenderer.invoke("sentinel:set-server-url", url);
  },
  openExternal: (url) => {
    if (!isSafeHttpUrl(url)) {
      return Promise.reject(new Error("Blocked unsafe external URL"));
    }
    return ipcRenderer.invoke("sentinel:open-external", url);
  },
  onCommandPalette: (cb) => {
    if (typeof cb !== "function") return () => {};
    const listener = () => cb();
    ipcRenderer.on("sentinel:command-palette", listener);
    return () => ipcRenderer.removeListener("sentinel:command-palette", listener);
  },
});
