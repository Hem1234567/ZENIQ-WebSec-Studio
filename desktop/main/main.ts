import { app, BrowserWindow, dialog, ipcMain, Menu, shell } from "electron";
import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const APP_VERSION = "1.0.0";
const isDev = !app.isPackaged;

let mainWindow: BrowserWindow | null = null;
let backendProcess: ChildProcess | null = null;
let backendInfo: { backendUrl: string; token: string; version: string; mode: "development" | "packaged"; dataDir: string } | null = null;

function resolveDataDir(): string {
  if (process.env.ZENIQ_DATA_DIR) {
    return process.env.ZENIQ_DATA_DIR;
  }
  const portableDir = process.env.ZENIQ_PORTABLE_DIR || process.env.PORTABLE_EXECUTABLE_DIR;
  if (portableDir) {
    return path.join(portableDir, "ZENIQ-Data");
  }
  const base = process.env.LOCALAPPDATA || path.join(app.getPath("home"), "AppData", "Local");
  return path.join(base, "ZENIQ-WebSec-Studio");
}

function findFreePort(preferred: number): Promise<number> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", () => {
      const fallback = net.createServer();
      fallback.once("error", () => resolve(preferred));
      fallback.listen(0, "127.0.0.1", () => {
        const port = (fallback.address() as net.AddressInfo).port;
        fallback.close(() => resolve(port));
      });
    });
    server.listen(preferred, "127.0.0.1", () => {
      server.close(() => resolve(preferred));
    });
  });
}

async function waitForHealth(url: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/api/system/health`);
      if (res.ok) return true;
    } catch {
      // backend not ready yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

function backendExecutable(): { command: string; args: string[]; cwd: string } | null {
  if (process.env.ZENIQ_BACKEND_SELF_MANAGED === "1") return null;
  if (app.isPackaged) {
    const exe = path.join(process.resourcesPath, "backend", "zeniq-backend.exe");
    if (fs.existsSync(exe)) {
      return { command: exe, args: [], cwd: path.dirname(exe) };
    }
    return null;
  }
  const backendDir = path.join(__dirname, "..", "..", "backend");
  const python = process.env.ZENIQ_PYTHON || (process.platform === "win32" ? "python" : "python3");
  return { command: python, args: ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1"], cwd: backendDir };
}

async function startBackend(): Promise<void> {
  const dataDir = resolveDataDir();
  fs.mkdirSync(dataDir, { recursive: true });
  const token = process.env.ZENIQ_AUTH_TOKEN || crypto.randomBytes(32).toString("base64url");
  const port = await findFreePort(Number(process.env.ZENIQ_PORT || 8765));
  const backendUrl = `http://127.0.0.1:${port}`;
  const mode: "development" | "packaged" = app.isPackaged ? "packaged" : "development";
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ZENIQ_PORT: String(port),
    ZENIQ_AUTH_TOKEN: token,
    ZENIQ_DATA_DIR: dataDir,
    ZENIQ_PORTABLE_DIR: process.env.ZENIQ_PORTABLE_DIR || process.env.PORTABLE_EXECUTABLE_DIR || "",
    ZENIQ_LOG_FILE: path.join(dataDir, "logs", "backend.log"),
    PYTHONUNBUFFERED: "1",
  };
  // In development, a dedicated browser-dev backend (ZENIQ_DEV_NO_AUTH=1) may be used when explicitly requested.
  if (isDev && process.env.ZENIQ_EXTERNAL_BACKEND === "1") {
    backendInfo = { backendUrl, token: "", version: APP_VERSION, mode, dataDir };
    return;
  }
  const exe = backendExecutable();
  if (exe) {
    const args = [...exe.args];
    if (!app.isPackaged) args.push("--port", String(port));
    const logDir = path.join(dataDir, "logs");
    fs.mkdirSync(logDir, { recursive: true });
    backendProcess = spawn(exe.command, args, {
      cwd: exe.cwd,
      env,
      windowsHide: true,
      stdio: ["ignore", "ignore", "ignore"],
    });
    // Backend writes its own log file (ZENIQ_LOG_FILE) so output is captured even for PyInstaller onefile children.
    backendProcess.on("exit", (code) => {
      backendProcess = null;
      if (code !== 0 && code !== null && mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send("zeniq:menu-action", "backend-exited");
      }
    });
    const healthy = await waitForHealth(backendUrl, 45000);
    if (!healthy) {
      dialog.showMessageBox({
        type: "error",
        title: "ZENIQ WebSec Studio",
        message: "The local backend did not start in time.",
        detail: `See the backend log in ${logDir}`,
      });
    }
  }
  backendInfo = { backendUrl, token, version: APP_VERSION, mode, dataDir };
}

function stopBackend(): void {
  if (!backendProcess) return;
  const proc = backendProcess;
  backendProcess = null;
  try {
    if (process.platform === "win32" && proc.pid) {
      spawn("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { windowsHide: true });
    } else {
      proc.kill("SIGTERM");
    }
  } catch {
    // process already gone
  }
}

function buildMenu(): void {
  const template: Electron.MenuItemConstructorOptions[] = [
    {
      label: "File",
      submenu: [
        { label: "New Project", accelerator: "CmdOrCtrl+N", click: () => mainWindow?.webContents.send("zeniq:menu-action", "new-project") },
        { type: "separator" },
        { role: "quit", label: "Exit" },
      ],
    },
    {
      label: "View",
      submenu: [
        { role: "reload" },
        { role: "toggleDevTools", visible: isDev },
        { type: "separator" },
        { role: "resetZoom" },
        { role: "zoomIn" },
        { role: "zoomOut" },
        { type: "separator" },
        { role: "togglefullscreen" },
      ],
    },
    {
      label: "Help",
      submenu: [
        { label: "About ZENIQ WebSec Studio", click: () => mainWindow?.webContents.send("zeniq:menu-action", "about") },
        { label: "Documentation", click: () => shell.openExternal("https://github.com/Hem1234567/ZENIQ-WebSec-Studio#readme") },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function isAllowedExternal(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1120,
    minHeight: 700,
    backgroundColor: "#080D16",
    title: "ZENIQ WebSec Studio",
    icon: path.join(__dirname, "..", "..", "resources", "icons", "icon.ico"),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });
  mainWindow.once("ready-to-show", () => mainWindow?.show());

  const devUrl = process.env.ZENIQ_DEV_URL;
  if (isDev && devUrl) {
    void mainWindow.loadURL(devUrl);
  } else {
    void mainWindow.loadFile(path.join(__dirname, "..", "..", "dist", "renderer", "index.html"));
  }

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (isAllowedExternal(url)) void shell.openExternal(url);
    return { action: "deny" };
  });
  mainWindow.webContents.on("will-navigate", (event, url) => {
    const current = mainWindow?.webContents.getURL() || "";
    if (url !== current && !url.startsWith("file://") && !url.startsWith("http://127.0.0.1:5173")) {
      event.preventDefault();
      if (isAllowedExternal(url)) void shell.openExternal(url);
    }
  });
  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

function registerIpc(): void {
  ipcMain.handle("zeniq:backend-info", () => backendInfo);
  ipcMain.handle("zeniq:app-info", () => ({
    version: APP_VERSION,
    electron: process.versions.electron,
    chrome: process.versions.chrome,
    node: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    packaged: app.isPackaged,
  }));
  ipcMain.handle("zeniq:select-directory", async () => {
    if (!mainWindow) return null;
    const res = await dialog.showOpenDialog(mainWindow, { properties: ["openDirectory"] });
    return res.canceled || res.filePaths.length === 0 ? null : res.filePaths[0];
  });
  ipcMain.handle("zeniq:select-file", async (_event, filters?: { name: string; extensions: string[] }[]) => {
    if (!mainWindow) return null;
    const res = await dialog.showOpenDialog(mainWindow, { properties: ["openFile"], filters: filters || undefined });
    return res.canceled || res.filePaths.length === 0 ? null : res.filePaths[0];
  });
  ipcMain.handle("zeniq:open-external", async (_event, url: string) => {
    if (!isAllowedExternal(url)) return false;
    await shell.openExternal(url);
    return true;
  });
  ipcMain.handle("zeniq:show-item-in-folder", async (_event, filePath: string) => {
    if (typeof filePath === "string" && filePath.length > 0) shell.showItemInFolder(filePath);
  });
}

const singleInstance = app.requestSingleInstanceLock();
if (!singleInstance) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    registerIpc();
    buildMenu();
    await startBackend();
    createWindow();
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on("before-quit", () => {
    stopBackend();
  });
  app.on("window-all-closed", () => {
    stopBackend();
    if (process.platform !== "darwin") app.quit();
  });
}
