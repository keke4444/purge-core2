/**
 * MCP config generation — wires the purge MCP server into each agent's config file.
 *
 * Every agent uses a different MCP config format, handled one by one here.
 * Only JSON / TOML config is written; no other user settings are touched.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const HOME = (process.env.HOME || process.env.USERPROFILE || '').replace(/\\/g, '/');
/** OpenCode reads global config from $XDG_CONFIG_HOME/opencode */
const XDG_CONFIG_HOME = (process.env.XDG_CONFIG_HOME || `${HOME}/.config`).replace(/\\/g, '/');
/** Trae CN keeps its user settings under %APPDATA%\Trae CN */
const APPDATA = (process.env.APPDATA || `${HOME}/AppData/Roaming`).replace(/\\/g, '/');

/** MCP server launch command (absolute path, avoiding PATH dependence) */
export function serverSpec(serverPath, options = {}) {
  const spec = { command: process.execPath, args: [serverPath] };
  // --mcp-rules=<preset> makes the server carry the rule contract in its
  // initialize instructions, which has no size cap (unlike a host's rule file).
  if (options.rules) spec.env = { PURGE_MCP_RULES: options.rules };
  return spec;
}

/** MCP config file locations and formats per agent */
export const MCP_TARGETS = {
  claude: {
    label: 'Claude Code',
    file: () => `${HOME}/.claude.json`,
    format: 'claude-json',
    note: 'The mcpServers section of user-level ~/.claude.json',
  },
  'claude-desktop': {
    label: 'Claude Desktop',
    file: () => {
      const p = process.platform === 'win32'
        ? process.env.APPDATA
        : process.platform === 'darwin'
          ? `${HOME}/Library/Application Support`
          : `${HOME}/.config`;
      return `${String(p).replace(/\\/g, '/')}/Claude/claude_desktop_config.json`;
    },
    format: 'claude-json',
    note: 'The mcpServers section of claude_desktop_config.json',
  },
  cursor: {
    label: 'Cursor',
    file: () => `${HOME}/.cursor/mcp.json`,
    format: 'claude-json',
    note: 'The mcpServers section of ~/.cursor/mcp.json',
  },
  cline: {
    label: 'Cline',
    file: () => `${HOME}/.cline/mcp_settings.json`,
    format: 'claude-json',
    note: 'The mcp_settings.json of Cline',
  },
  continue: {
    label: 'Continue',
    file: () => `${HOME}/.continue/config.json`,
    format: 'continue-json',
    note: 'The mcpServers array of Continue',
  },
  codex: {
    label: 'Codex',
    file: () => `${HOME}/.codex/config.toml`,
    format: 'codex-toml',
    note: 'The mcp_servers table of ~/.codex/config.toml',
  },
  gemini: {
    label: 'Gemini CLI',
    file: () => `${HOME}/.gemini/settings.json`,
    format: 'claude-json',
    note: 'The mcpServers section of ~/.gemini/settings.json',
  },
  opencode: {
    label: 'OpenCode (CLI + desktop)',
    file: () => `${XDG_CONFIG_HOME}/opencode/opencode.json`,
    format: 'opencode-json',
    note: 'The mcp section of ~/.config/opencode/opencode.json; CLI 1.x and desktop 2.x share this file',
  },
  trae: {
    label: 'Trae (IDE)',
    file: () => `${APPDATA}/Trae CN/User/mcp.json`,
    format: 'claude-json',
    note: 'The mcpServers section of the Trae user mcp.json (international build uses Trae/ instead of Trae CN/)',
  },
  codebuddy: {
    label: 'CodeBuddy / WorkBuddy',
    file: () => `${HOME}/.codebuddy/mcp.json`,
    format: 'claude-json',
    note: 'The mcpServers section of ~/.codebuddy/mcp.json; pair with PURGE_MCP_RULES to deliver rules over MCP instead of the capped rule file',
  },
};

export function listMcpTargets() {
  return Object.entries(MCP_TARGETS).map(([id, t]) => ({ id, label: t.label, note: t.note }));
}

const ENTRY_NAME = 'purge';

/** Generate a config snippet in a given format (for display / manual pasting) */
export function snippetFor(format, serverPath, options = {}) {
  const spec = serverSpec(serverPath, options);
  if (format === 'claude-json') {
    return JSON.stringify({ mcpServers: { [ENTRY_NAME]: spec } }, null, 2);
  }
  if (format === 'continue-json') {
    return JSON.stringify({
      mcpServers: [{ name: ENTRY_NAME, command: spec.command, args: spec.args }],
    }, null, 2);
  }
  if (format === 'codex-toml') {
    return `[mcp_servers.${ENTRY_NAME}]\ncommand = ${JSON.stringify(spec.command)}\nargs = [${spec.args.map((a) => JSON.stringify(a)).join(', ')}]`;
  }
  if (format === 'opencode-json') {
    return JSON.stringify({
      $schema: 'https://opencode.ai/config.json',
      mcp: { [ENTRY_NAME]: openCodeEntry(spec) },
    }, null, 2);
  }
  return JSON.stringify({ mcpServers: { [ENTRY_NAME]: spec } }, null, 2);
}

/**
 * The entry shape OpenCode expects.
 * OpenCode 1.x (CLI) reads a flat `mcp.<name>`; OpenCode 2.x (desktop) migrates that on read,
 * but writes its own file as `mcp.servers.<name>` with `disabled` instead of `enabled`.
 * The flat form is accepted by both, so it is the one we emit.
 */
function openCodeEntry(spec) {
  return {
    type: 'local',
    command: [spec.command, ...spec.args],
    enabled: true,
  };
}

/** Read JSON (comments and trailing commas are not handled; returns null on error) */
function readJson(fp) {
  try {
    const t = fs.readFileSync(fp, 'utf8').replace(/^\uFEFF/, '');
    return JSON.parse(t);
  } catch { return null; }
}

function atomicWrite(fp, text) {
  fs.mkdirSync(path.dirname(fp), { recursive: true });
  const tmp = `${fp}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, text, 'utf8');
  fs.renameSync(tmp, fp);
}

/**
 * Write the MCP config.
 * @returns { action, file, entry, snippet }
 */
export function installMcp(targetId, serverPath, options = {}) {
  const t = MCP_TARGETS[targetId];
  if (!t) throw new Error(`Unknown MCP target: ${targetId}. Available: ${Object.keys(MCP_TARGETS).join(', ')}`);
  const file = t.file();
  const spec = serverSpec(serverPath, options);
  const snippet = snippetFor(t.format, serverPath, options);

  if (options.dryRun) return { action: 'dry-run', file, entry: ENTRY_NAME, snippet };

  if (t.format === 'codex-toml') {
    let text = '';
    try { text = fs.readFileSync(file, 'utf8'); } catch { text = ''; }
    if (text.includes(`[mcp_servers.${ENTRY_NAME}]`)) {
      return { action: 'exists', file, entry: ENTRY_NAME, snippet };
    }
    const next = (text.trim() ? text.trimEnd() + '\n\n' : '') + snippet + '\n';
    atomicWrite(file, next);
    return { action: 'installed', file, entry: ENTRY_NAME, snippet };
  }

  if (t.format === 'continue-json') {
    const cfg = readJson(file) || {};
    cfg.mcpServers = Array.isArray(cfg.mcpServers) ? cfg.mcpServers : [];
    const exist = cfg.mcpServers.find((x) => x.name === ENTRY_NAME);
    if (exist) {
      exist.command = spec.command;
      exist.args = spec.args;
    } else {
      cfg.mcpServers.push({ name: ENTRY_NAME, command: spec.command, args: spec.args });
    }
    atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
    return { action: exist ? 'updated' : 'installed', file, entry: ENTRY_NAME, snippet };
  }

  if (t.format === 'opencode-json') {
    const cfg = readJson(file) || {};
    if (!cfg.$schema) cfg.$schema = 'https://opencode.ai/config.json';
    cfg.mcp = cfg.mcp && typeof cfg.mcp === 'object' ? cfg.mcp : {};

    // If the file is already in the OpenCode 2.x shape, write there; otherwise use the flat 1.x shape.
    const v2 = cfg.mcp.servers && typeof cfg.mcp.servers === 'object';
    const bucket = v2 ? cfg.mcp.servers : cfg.mcp;
    const existed = Boolean(bucket[ENTRY_NAME]);

    if (v2) {
      bucket[ENTRY_NAME] = {
        type: 'local',
        command: [spec.command, ...spec.args],
        disabled: false,
      };
    } else {
      bucket[ENTRY_NAME] = openCodeEntry(spec);
    }

    if (!options.noBackup && fs.existsSync(file)) {
      const ts = new Date().toISOString().replace(/[:.]/g, '-');
      try { fs.copyFileSync(file, `${file}.bak.${ts}`); } catch { /* ignore */ }
    }
    atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
    return { action: existed ? 'updated' : 'installed', file, entry: ENTRY_NAME, snippet };
  }

  // claude-json family
  const cfg = readJson(file) || {};
  cfg.mcpServers = cfg.mcpServers && typeof cfg.mcpServers === 'object' ? cfg.mcpServers : {};
  const existed = Boolean(cfg.mcpServers[ENTRY_NAME]);
  cfg.mcpServers[ENTRY_NAME] = spec;
  // Backup
  if (!options.noBackup && fs.existsSync(file)) {
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    try { fs.copyFileSync(file, `${file}.bak.${ts}`); } catch { /* ignore */ }
  }
  atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
  return { action: existed ? 'updated' : 'installed', file, entry: ENTRY_NAME, snippet };
}

/** Remove the MCP config */
export function uninstallMcp(targetId) {
  const t = MCP_TARGETS[targetId];
  if (!t) throw new Error(`Unknown MCP target: ${targetId}`);
  const file = t.file();
  if (!fs.existsSync(file)) return { action: 'missing', file };

  if (t.format === 'codex-toml') {
    let text = fs.readFileSync(file, 'utf8');
    const re = new RegExp(`\\[mcp_servers\\.${ENTRY_NAME}\\][\\s\\S]*?(?=\\n\\[|$)`);
    if (!re.test(text)) return { action: 'no-entry', file };
    text = text.replace(re, '').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
    atomicWrite(file, text);
    return { action: 'removed', file };
  }

  const cfg = readJson(file);
  if (!cfg) return { action: 'unreadable', file };

  if (t.format === 'continue-json') {
    if (!Array.isArray(cfg.mcpServers)) return { action: 'no-entry', file };
    const before = cfg.mcpServers.length;
    cfg.mcpServers = cfg.mcpServers.filter((x) => x.name !== ENTRY_NAME);
    if (cfg.mcpServers.length === before) return { action: 'no-entry', file };
    atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
    return { action: 'removed', file };
  }

  if (t.format === 'opencode-json') {
    const mcp = cfg.mcp || {};
    const v2 = mcp.servers && typeof mcp.servers === 'object';
    const bucket = v2 ? mcp.servers : mcp;
    if (!bucket[ENTRY_NAME]) return { action: 'no-entry', file };
    delete bucket[ENTRY_NAME];
    atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
    return { action: 'removed', file };
  }

  if (!cfg.mcpServers?.[ENTRY_NAME]) return { action: 'no-entry', file };
  delete cfg.mcpServers[ENTRY_NAME];
  atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
  return { action: 'removed', file };
}

/** Check MCP config status */
export function inspectMcp(targetId) {
  const t = MCP_TARGETS[targetId];
  if (!t) return { file: null, installed: false };
  const file = t.file();
  if (!fs.existsSync(file)) return { file, exists: false, installed: false };
  try {
    const text = fs.readFileSync(file, 'utf8');
    if (t.format === 'codex-toml') {
      return { file, exists: true, installed: text.includes(`[mcp_servers.${ENTRY_NAME}]`) };
    }
    if (t.format === 'opencode-json') {
      const cfg = JSON.parse(text.replace(/^\uFEFF/, ''));
      const mcp = cfg.mcp || {};
      const bucket = mcp.servers && typeof mcp.servers === 'object' ? mcp.servers : mcp;
      return { file, exists: true, installed: Boolean(bucket[ENTRY_NAME]) };
    }
    return { file, exists: true, installed: text.includes(`"${ENTRY_NAME}"`) };
  } catch { return { file, exists: true, installed: false }; }
}

export { ENTRY_NAME, HOME };
