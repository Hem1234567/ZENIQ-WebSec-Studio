export {};

declare global {
  interface Window {
    zeniq?: {
      getBackendInfo(): Promise<{ backendUrl: string; token: string; version: string; mode: "development" | "packaged"; dataDir: string }>;
      getAppInfo(): Promise<{ version: string; electron: string; chrome: string; node: string; platform: string; arch: string; packaged: boolean }>;
      selectDirectory(): Promise<string | null>;
      selectFile(filters?: { name: string; extensions: string[] }[]): Promise<string | null>;
      openExternal(url: string): Promise<boolean>;
      showItemInFolder(path: string): Promise<void>;
      onMenuAction(callback: (action: string) => void): () => void;
    };
  }
}
