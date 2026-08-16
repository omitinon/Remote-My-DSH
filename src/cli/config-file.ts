// CLI-side config file helpers (PLAN.md §7).
// The profile/gateway.yml I/O lives in src/config.ts — `profileDir` /
// `gatewayConfigPath` / `loadGatewayConfigFile` / `saveGatewayConfigFile`
// (implemented by the server-side agent). The CLI only reuses them and adds
// directory bootstrap.
import { mkdir } from 'node:fs/promises';
import {
  defaultConfig,
  type GatewayConfig,
  loadGatewayConfigFile,
  saveGatewayConfigFile,
  profileDir,
  gatewayConfigPath,
} from '../config.js';

// Re-export the shared config I/O so other CLI modules import from one place.
export { profileDir, gatewayConfigPath, loadGatewayConfigFile, saveGatewayConfigFile };

/**
 * Ensure $DSH_HOME/profiles/<profile> exists (mkdir -p) and return its path.
 * Gateway/verifier files are written under this directory.
 */
export async function ensureProfileDir(): Promise<string> {
  const dir = profileDir();
  await mkdir(dir, { recursive: true });
  return dir;
}

/** Load gateway.yml; fall back to defaults when the file is not present yet. */
export async function loadConfigOrDefaults(): Promise<GatewayConfig> {
  return loadGatewayConfigFile() ?? defaultConfig();
}
