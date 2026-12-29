// Starts the FastAPI backend for browser-based UI development.
// This sets ZENIQ_DEV_NO_AUTH=1 for local convenience only. Electron never uses this flag.
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const python = process.env.ZENIQ_PYTHON || (process.platform === "win32" ? "python" : "python3");
const child = spawn(
  python,
  ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", process.env.ZENIQ_PORT || "8765"],
  {
    cwd: path.join(root, "backend"),
    stdio: "inherit",
    env: { ...process.env, ZENIQ_DEV_NO_AUTH: "1", PYTHONUNBUFFERED: "1" },
  }
);
child.on("exit", (code) => process.exit(code ?? 0));
