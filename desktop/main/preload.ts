import { contextBridge, ipcRenderer } from "electron";
import type { AppInfo, BackendInfo, ZeniqBridge } from "../shared/types";

const bridge: ZeniqBridge = {
  getBackendInfo: () => ipcRenderer.invoke("zeniq:backend-info") as Promise<BackendInfo>,
  getAppInfo: () => ipcRenderer.invoke("zeniq:app-info") as Promise<AppInfo>,
  selectDirectory: () => ipcRenderer.invoke("zeniq:select-directory") as Promise<string | null>,
  selectFile: (filters) => ipcRenderer.invoke("zeniq:select-file", filters) as Promise<string | null>,
  openExternal: (url) => ipcRenderer.invoke("zeniq:open-external", url) as Promise<boolean>,
  showItemInFolder: (path) => ipcRenderer.invoke("zeniq:show-item-in-folder", path) as Promise<void>,
  onMenuAction: (callback) => {
    const listener = (_event: Electron.IpcRendererEvent, action: string) => callback(action);
    ipcRenderer.on("zeniq:menu-action", listener);
    return () => ipcRenderer.removeListener("zeniq:menu-action", listener);
  },
};

contextBridge.exposeInMainWorld("zeniq", bridge);
