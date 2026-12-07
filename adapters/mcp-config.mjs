/**
 * MCP 配置生成 —— 把 purge MCP server 接进各 agent 的配置文件。
 *
 * 每个 agent 的 MCP 配置格式不同，这里逐个处理。
 * 只写 JSON / TOML 配置，不动用户的其它设置。
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const HOME = (process.env.HOME || process.env.USERPROFILE || '').replace(/\\/g, '/');

/** MCP server 启动命令（绝对路径，避免 PATH 依赖） */
export function serverSpec(serverPath) {
  return { command: process.execPath, args: [serverPath] };
}

/** 各 agent 的 MCP 配置文件位置与格式 */
export const MCP_TARGETS = {
  claude: {
    label: 'Claude Code',
    file: () => `${HOME}/.claude.json`,
    format: 'claude-json',
    note: '用户级 ~/.claude.json 的 mcpServers 段',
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
    note: 'claude_desktop_config.json 的 mcpServers 段',
  },
  cursor: {
    label: 'Cursor',
    file: () => `${HOME}/.cursor/mcp.json`,
    format: 'claude-json',
    note: '~/.cursor/mcp.json 的 mcpServers 段',
  },
  cline: {
    label: 'Cline',
    file: () => `${HOME}/.cline/mcp_settings.json`,
    format: 'claude-json',
    note: 'Cline 的 mcp_settings.json',
  },
  continue: {
    label: 'Continue',
    file: () => `${HOME}/.continue/config.json`,
    format: 'continue-json',
    note: 'Continue 的 mcpServers 数组',
  },
  codex: {
    label: 'Codex',
    file: () => `${HOME}/.codex/config.toml`,
    format: 'codex-toml',
    note: '~/.codex/config.toml 的 mcp_servers 表',
  },
  gemini: {
    label: 'Gemini CLI',
    file: () => `${HOME}/.gemini/settings.json`,
    format: 'claude-json',
    note: '~/.gemini/settings.json 的 mcpServers 段',
  },
};

export function listMcpTargets() {
  return Object.entries(MCP_TARGETS).map(([id, t]) => ({ id, label: t.label, note: t.note }));
}

const ENTRY_NAME = 'purge';

/** 生成某格式的配置片段（用于展示 / 手动粘贴） */
export function snippetFor(format, serverPath) {
  const spec = serverSpec(serverPath);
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
  return JSON.stringify({ mcpServers: { [ENTRY_NAME]: spec } }, null, 2);
}

/** 读 JSON（容忍注释与尾逗号不处理，出错返回 null） */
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
 * 写入 MCP 配置。
 * @returns { action, file, entry, snippet }
 */
export function installMcp(targetId, serverPath, options = {}) {
  const t = MCP_TARGETS[targetId];
  if (!t) throw new Error(`未知 MCP 目标：${targetId}。可用：${Object.keys(MCP_TARGETS).join(', ')}`);
  const file = t.file();
  const spec = serverSpec(serverPath);
  const snippet = snippetFor(t.format, serverPath);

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

  // claude-json 族
  const cfg = readJson(file) || {};
  cfg.mcpServers = cfg.mcpServers && typeof cfg.mcpServers === 'object' ? cfg.mcpServers : {};
  const existed = Boolean(cfg.mcpServers[ENTRY_NAME]);
  cfg.mcpServers[ENTRY_NAME] = spec;
  // 备份
  if (!options.noBackup && fs.existsSync(file)) {
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    try { fs.copyFileSync(file, `${file}.bak.${ts}`); } catch { /* ignore */ }
  }
  atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
  return { action: existed ? 'updated' : 'installed', file, entry: ENTRY_NAME, snippet };
}

/** 摘掉 MCP 配置 */
export function uninstallMcp(targetId) {
  const t = MCP_TARGETS[targetId];
  if (!t) throw new Error(`未知 MCP 目标：${targetId}`);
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

  if (!cfg.mcpServers?.[ENTRY_NAME]) return { action: 'no-entry', file };
  delete cfg.mcpServers[ENTRY_NAME];
  atomicWrite(file, JSON.stringify(cfg, null, 2) + '\n');
  return { action: 'removed', file };
}

/** 检查 MCP 配置状态 */
export function inspectMcp(targetId) {
  const t = MCP_TARGETS[targetId];
  if (!t) return { file: null, installed: false };
  const file = t.file();
  if (!fs.existsSync(file)) return { file, exists: false, installed: false };
  try {
    const text = fs.readFileSync(file, 'utf8');
    const installed = t.format === 'codex-toml'
      ? text.includes(`[mcp_servers.${ENTRY_NAME}]`)
      : text.includes(`"${ENTRY_NAME}"`);
    return { file, exists: true, installed };
  } catch { return { file, exists: true, installed: false }; }
}

export { ENTRY_NAME, HOME };
