import { spawn, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const project = fileURLToPath(new URL("../", import.meta.url));
const build = spawnSync(process.execPath, ["build/docker-build.mjs", "--dev", "--use-checked-in-catalog"], {
  cwd: project,
  stdio: "inherit"
});
if (build.error) throw build.error;
if (build.status !== 0) {
  process.exitCode = build.status ?? 1;
} else {
  await runIsolatedWeb();
}

async function runIsolatedWeb() {
  let state;
  let server;
  let shutdownSignal;
  const signalExitCode = (signal) => signal === "SIGINT" ? 130 : signal === "SIGTERM" ? 143 : 1;
  const forwardSignal = (signal) => {
    if (shutdownSignal) return;
    shutdownSignal = signal;
    server?.kill(signal);
  };
  const interrupt = () => forwardSignal("SIGINT");
  const terminate = () => forwardSignal("SIGTERM");
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", terminate);
  try {
    state = await mkdtemp(path.join(os.tmpdir(), "ccr-web-dev-"));
    const home = path.join(state, "home");
    const appData = path.join(state, "app-data");
    const userData = path.join(state, "user-data");
    await Promise.all([home, appData, userData].map((directory) => mkdir(directory, { mode: 0o700 })));
    if (shutdownSignal) {
      process.exitCode = signalExitCode(shutdownSignal);
      return;
    }
    const env = Object.fromEntries(["PATH", "Path", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "TMPDIR", "TEMP", "TMP"]
      .filter((key) => process.env[key] !== undefined)
      .map((key) => [key, process.env[key]]));
    server = spawn(process.execPath, [
      path.join(project, "packages/core/dist/main/server.js"),
      "--host", "127.0.0.1", "--port", "3469", "--no-open", "--no-gateway"
    ], {
      cwd: state,
      stdio: "inherit",
      env: {
        ...env,
        HOME: home,
        USERPROFILE: home,
        APPDATA: appData,
        LOCALAPPDATA: appData,
        XDG_CONFIG_HOME: appData,
        XDG_DATA_HOME: userData,
        CCR_INTERNAL_HOME_DIR: home,
        CCR_INTERNAL_APP_DATA_DIR: appData,
        CCR_INTERNAL_USER_DATA_DIR: userData,
        CCR_MODEL_CATALOG_PATH: path.join(project, "packages/core/dist/models.json")
      }
    });
    process.exitCode = await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.once("exit", (code, signal) => resolve(code ?? signalExitCode(signal)));
    });
  } finally {
    server = undefined;
    try {
      // This is the private directory just returned by mkdtemp, never a caller path.
      if (state) await rm(state, { recursive: true, force: true });
    } finally {
      process.off("SIGINT", interrupt);
      process.off("SIGTERM", terminate);
    }
  }
}
