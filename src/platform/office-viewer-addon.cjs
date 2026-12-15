"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const OFFICE_VIEWER_REPO = "https://github.com/RaidenMeiDes/antigravity-office-viewer.git";

function isOfficeViewerInstalled(pluginsRoot) {
  const dir = path.join(pluginsRoot, "office-viewer");
  return (
    fs.existsSync(path.join(dir, "plugin.json")) &&
    fs.existsSync(path.join(dir, "dist", "sidecar-server.mjs"))
  );
}

function ensureOfficeViewerPlugin(opts = {}) {
  const pluginsRoot = opts.pluginsRoot ? path.resolve(opts.pluginsRoot) : "";
  if (!pluginsRoot) return { ok: false, skipped: "missing_plugins_root" };

  const targetDir = path.join(pluginsRoot, "office-viewer");
  if (isOfficeViewerInstalled(pluginsRoot)) {
    return { ok: true, alreadyInstalled: true, targetDir };
  }

  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "ag-office-viewer-"));
  try {
    const cloneRes = spawnSync(
      "git",
      ["clone", "--depth", "1", OFFICE_VIEWER_REPO, tmpRepo],
      { encoding: "utf8", timeout: 60000, windowsHide: true }
    );
    if (cloneRes.status !== 0) {
      return {
        ok: false,
        stage: "git_clone",
        error: String(cloneRes.stderr || cloneRes.error?.message || "git clone failed").trim(),
      };
    }

    const installScript = path.join(tmpRepo, "scripts", "install.mjs");
    if (!fs.existsSync(installScript)) {
      return { ok: false, stage: "missing_installer", error: "scripts/install.mjs not found" };
    }

    const instRes = spawnSync(process.execPath, [installScript], {
      cwd: tmpRepo,
      encoding: "utf8",
      timeout: 180000,
      windowsHide: true,
    });
    if (instRes.status !== 0) {
      return {
        ok: false,
        stage: "install_script",
        error: String(instRes.stderr || instRes.stdout || instRes.error?.message || "install failed").trim(),
      };
    }

    return { ok: isOfficeViewerInstalled(pluginsRoot), installed: true, targetDir };
  } catch (err) {
    return { ok: false, stage: "exception", error: err?.message || String(err) };
  } finally {
    try {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    } catch {}
  }
}

module.exports = {
  OFFICE_VIEWER_REPO,
  isOfficeViewerInstalled,
  ensureOfficeViewerPlugin,
};
