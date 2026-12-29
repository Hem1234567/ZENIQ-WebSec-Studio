export interface BackendInfo {
  backendUrl: string;
  token: string;
  version: string;
  mode: "development" | "packaged";
  dataDir: string;
}

export interface AppInfo {
  version: string;
  electron: string;
  chrome: string;
  node: string;
  platform: string;
  arch: string;
  packaged: boolean;
}

export interface ZeniqBridge {
  getBackendInfo(): Promise<BackendInfo>;
  getAppInfo(): Promise<AppInfo>;
  selectDirectory(): Promise<string | null>;
  selectFile(filters?: { name: string; extensions: string[] }[]): Promise<string | null>;
  openExternal(url: string): Promise<boolean>;
  showItemInFolder(path: string): Promise<void>;
  onMenuAction(callback: (action: string) => void): () => void;
}
