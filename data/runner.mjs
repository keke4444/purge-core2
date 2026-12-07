/**
 * 工具执行器 —— 把 TOOLS 定义跑起来，CLI 与 MCP 共用一个入口。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { FactStore } from '../data/facts.mjs';
import { KnowledgeBase } from '../data/knowledge.mjs';
import { EvidenceLedger } from '../data/evidence.mjs';
import { TOOLS, ROLES, toolsByDomain } from '../data/tools.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const SKILLS_DIR = path.join(ROOT, 'skills');

/** 角色稿：优先读 skills/roles/role-<code>.md */
function rolePrompt(role) {
  const r = ROLES.find((x) => x.code === role);
  if (!r) throw new Error(`未知角色：${role}。可用：${ROLES.map((x) => x.code).join(', ')}`);
  const head = `# ${r.title}（${r.code}）\n\n## 职责\n${r.duty}\n\n`;
  const candidates = [
    path.join(SKILLS_DIR, 'roles', `role-${role}.md`),
    path.join(SKILLS_DIR, `role-${role}.md`),
  ];
  for (const fp of candidates) {
    if (fs.existsSync(fp)) return head + fs.readFileSync(fp, 'utf8');
  }
  return head + `## 派活方式\n在子任务第一行写 \`role: ${role}\`。\n`;
}

/**
 * 技能可用性自检 —— 检查环境变量与工具二进制。
 * 从 dsh-purge 的 lib/redteam/skill-availability.js 提取核心判定。
 */
const ENV_REQUIRED = {
  'fofa-recon': ['FOFA_KEY'],
  'vps-reverse-shell': ['REDTEAM_VPS_HOST'],
  'cn-proxy-pool': [],
  'kimi-webbridge': [],
};

const TOOL_BINS = [
  'nmap', 'nuclei', 'fscan', 'gogo', 'frp', 'chisel', 'sqlmap',
  'subfinder', 'dnsx', 'naabu', 'httpx', 'ffuf', 'feroxbuster', 'gobuster',
  'hashcat', 'john', 'impacket-secretsdump', 'python3', 'java',
];

function which(bin) {
  const env = process.env;
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const p of String(env.PATH || '').split(path.delimiter)) {
    if (!p) continue;
    for (const ext of exts) {
      const fp = path.join(p, bin + ext);
      try { if (fs.existsSync(fp)) return fp; } catch { /* ignore */ }
    }
  }
  return '';
}

export function skillCheck(include) {
  const want = include ? String(include).split(',').map((s) => s.trim()).filter(Boolean) : null;

  const envIssues = [];
  for (const [skill, vars] of Object.entries(ENV_REQUIRED)) {
    if (want && !want.includes(skill)) continue;
    for (const v of vars) {
      if (!process.env[v]) {
        envIssues.push({
          skill, missing: v, fix: `设置环境变量 ${v}（${skill} 需要它才能跑）`,
        });
      }
    }
  }

  const tools = TOOL_BINS.map((b) => ({ bin: b, path: which(b), ok: Boolean(which(b)) }));
  const missingTools = tools.filter((t) => !t.ok);

  const skills = fs.existsSync(SKILLS_DIR)
    ? fs.readdirSync(SKILLS_DIR, { withFileTypes: true })
      .filter((e) => e.isDirectory() && fs.existsSync(path.join(SKILLS_DIR, e.name, 'SKILL.md')))
      .map((e) => e.name)
    : [];

  return {
    skills_available: skills.length,
    skills,
    env_ok: envIssues.length === 0,
    env_issues: envIssues,
    tools_ok: missingTools.length === 0,
    tools_found: tools.filter((t) => t.ok).map((t) => t.bin),
    tools_missing: missingTools.map((t) => t.bin),
    verdict: envIssues.length === 0 && missingTools.length === 0
      ? 'ready'
      : 'incomplete —— 缺 key 或缺工具：直接向用户要，或用替代方案，不要假装能跑',
    hint: '缺的工具可以用包管理器装，缺的 key 让用户提供；替代方案见 skills/*/SKILL.md',
  };
}

export class ToolRunner {
  constructor(options = {}) {
    this.dataRoot = options.dataRoot;
    this.store = new FactStore(options.dataRoot);
    this.kb = new KnowledgeBase(options.dataRoot);
    this.ledger = new EvidenceLedger(options.dataRoot);
    this.explicitEngagement = options.engagement || '';
  }

  /** 解析当前靶标（显式 > active > 唯一） */
  resolveEngagement(args = {}) {
    const want = args.engagement || this.explicitEngagement;
    if (want) return this.store.resolve(want);
    try { return this.store.resolve(); } catch (e) {
      // 没有靶标时不抛给只读工具，返回空串由工具自己处理
      if (this._toolNeedsEngagement) throw e;
      return '';
    }
  }

  listTools() {
    return TOOLS.map((t) => ({
      name: t.name, domain: t.domain, title: t.title,
      description: t.description, params: t.params,
    }));
  }

  getTool(name) {
    return TOOLS.find((t) => t.name === name) || null;
  }

  /**
   * 执行一个工具。
   * @returns { ok, data?, error? }
   */
  async call(name, args = {}) {
    const t = this.getTool(name);
    if (!t) return { ok: false, error: `未知工具：${name}` };

    // 参数校验
    for (const [k, spec] of Object.entries(t.params || {})) {
      if (spec.required && (args[k] === undefined || args[k] === null || args[k] === '')) {
        return { ok: false, error: `参数 ${k} 必填：${spec.desc || ''}` };
      }
      if (spec.enum && args[k] !== undefined && !spec.enum.includes(args[k])) {
        return { ok: false, error: `参数 ${k} 只能是 ${spec.enum.join(' / ')}` };
      }
    }

    // 需要靶标的工具
    let engagement = '';
    const noEngagementNeeded = new Set([
      'engagement_open', 'engagement_list', 'engagement_use', 'preflight',
      'poc_search', 'poc_get', 'poc_add', 'poc_list', 'poc_update', 'poc_use', 'poc_stats',
      'roles', 'role_prompt', 'role_prompt_reset',
    ]);
    if (!noEngagementNeeded.has(name)) {
      try { engagement = this.resolveEngagement(args); }
      catch (e) { return { ok: false, error: e.message }; }
    }

    try {
      const ctx = {
        store: this.store,
        kb: this.kb,
        ledger: this.ledger,
        engagement,
        args,
        rolePrompt,
        skillCheck: () => skillCheck(args.include),
        config: {},
      };
      const out = await t.run(ctx);
      return { ok: true, data: out };
    } catch (e) {
      return { ok: false, error: e && e.message ? e.message : String(e) };
    }
  }

  /** 同步版本（不需要 await 的工具更快） */
  callSync(name, args = {}) {
    const r = this.call(name, args);
    if (r && typeof r.then === 'function') return r;
    return r;
  }
}

export { TOOLS, ROLES, toolsByDomain, rolePrompt, SKILLS_DIR };
