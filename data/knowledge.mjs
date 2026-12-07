/**
 * 知识库 —— POC/EXP 沉淀与复用记账（JSON 落盘，跨靶标共享）。
 *
 * 从 dsh-purge 的 lib/redteam/store-core.js（SQLite poc 表 + FTS5）提取语义，
 * 改为单一 JSON 文件 + 内存检索。去掉 FTS5，用关键词倒排 + 打分排序。
 */
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

const nowIso = () => new Date().toISOString();

export const POC_KINDS = ['poc', 'exp', 'script', 'template', 'payload'];
export const POC_SOURCES = ['web', 'self', 'manual', 'nuclei-template', 'kb', 'exploitdb'];

/** 14 类知识库分类（与 dsh-purge 一致） */
export const POC_CATEGORIES = [
  'Web 应用', '中间件', '框架/CMS', '数据库', '网络设备', '安全设备',
  '操作系统', '云平台', '工控/物联网', 'AI/模型', '内网横向', '提权',
  '取证/分析', '其他',
];

/** 按标题/组件/CVE 猜分类 */
export function guessCategory(text) {
  const t = String(text || '').toLowerCase();
  const map = [
    [/wordpress|drupal|joomla|cms|phpcms|dedecms/, '框架/CMS'],
    [/weblogic|tomcat|jboss|wildfly|nginx|apache|iis|jetty/, '中间件'],
    [/mysql|mssql|oracle|postgres|redis|mongodb|elasticsearch|memcache/, '数据库'],
    [/cisco|huawei|h3c|fortinet|paloalto|f5|juniper|router|switch|firewall/, '网络设备'],
    [/waf|ids|ips|sangfor|安全/, '安全设备'],
    [/windows|linux|kernel|sudo|suid|smb|rdp/, '操作系统'],
    [/aws|azure|aliyun|tencent|k8s|kubernetes|docker|rancher/, '云平台'],
    [/plc|scada|modbus|mqtt|iot|工控/, '工控/物联网'],
    [/llm|gpt|模型|prompt|agent/, 'AI/模型'],
    [/kerberos|ntlm|lateral|psexec|wmiexec|域/, '内网横向'],
    [/privesc|提权|token|uac/, '提权'],
    [/forensic|pcap|memory|volatility|取证/, '取证/分析'],
  ];
  for (const [re, cat] of map) if (re.test(t)) return cat;
  return 'Web 应用';
}

export class KnowledgeBase {
  constructor(root) {
    this.root = path.resolve(root || path.join(process.cwd(), '.purge'));
    this.file = path.join(this.root, 'knowledge.json');
    this._data = null;
  }

  _load() {
    if (this._data) return this._data;
    try {
      this._data = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (!Array.isArray(this._data.pocs)) this._data.pocs = [];
    } catch {
      this._data = { schema: 1, pocs: [], updated_at: nowIso() };
    }
    return this._data;
  }

  _save() {
    const d = this._load();
    d.updated_at = nowIso();
    fs.mkdirSync(this.root, { recursive: true });
    const tmp = this.file + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify(d, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, this.file);
  }

  /** 保存/更新 POC（按 code 幂等） */
  save(input = {}) {
    const d = this._load();
    const title = String(input.title || '').trim();
    if (!title) throw new Error('poc.title 必填');
    // code 优先用 CVE（便于检索），其次自定义，最后随机
    const cveNormalized = String(input.cve || '').trim().toUpperCase();
    const code = String(input.code || '').trim() ||
      (cveNormalized || 'poc-' + randomUUID().slice(0, 8));

    let p = d.pocs.find((x) => x.code === code);
    const isNew = !p;
    if (isNew) {
      p = { code, created_at: nowIso(), used_count: 0, verified: 0 };
      d.pocs.push(p);
    }
    Object.assign(p, {
      title,
      kind: POC_KINDS.includes(input.kind) ? input.kind : 'poc',
      source: POC_SOURCES.includes(input.source) ? input.source : 'self',
      source_url: input.source_url || '',
      category: input.category || guessCategory(title + ' ' + (input.component || '')),
      cve: input.cve || '',
      component: input.component || '',
      versions: input.versions || '',
      description: input.description || '',
      content: input.content || '',
      usage: input.usage || '',
      tags: Array.isArray(input.tags) ? input.tags : [],
      verified: input.verified ? 1 : 0,
      verified_note: input.verified_note || '',
      engagement: input.engagement || '',
      asset_target: input.asset_target || '',
      updated_at: nowIso(),
    });
    this._save();
    return { ...p, is_new: isNew };
  }

  get(codeOrId) {
    const d = this._load();
    return d.pocs.find((x) => x.code === codeOrId || x.cve === codeOrId) || null;
  }

  /** 检索：关键词倒排 + 排序（已验证优先 → 复用次数 → 相关度） */
  search(query = {}) {
    const d = this._load();
    let list = d.pocs;
    if (query.kind) list = list.filter((p) => p.kind === query.kind);
    if (query.source) list = list.filter((p) => p.source === query.source);
    if (query.category) list = list.filter((p) => p.category === query.category);
    if (query.component) list = list.filter((p) => String(p.component).toLowerCase().includes(String(query.component).toLowerCase()));
    if (query.verified !== undefined) list = list.filter((p) => Number(p.verified) === (query.verified ? 1 : 0));

    const q = String(query.q || '').trim().toLowerCase();
    let scored = list;
    if (q) {
      const words = q.split(/\s+/).filter(Boolean);
      scored = list
        .map((p) => {
          const hay = [p.title, p.cve, p.component, p.versions, p.description, p.content, p.usage, (p.tags || []).join(' ')]
            .join(' ').toLowerCase();
          let score = 0;
          for (const w of words) {
            if (hay.includes(w)) score += 1;
            if (String(p.cve).toLowerCase() === w) score += 5;
            if (String(p.title).toLowerCase().includes(w)) score += 2;
          }
          return { p, score };
        })
        .filter((x) => x.score > 0);
    } else {
      scored = list.map((p) => ({ p, score: 0 }));
    }

    scored.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      if (Number(b.p.verified) !== Number(a.p.verified)) return Number(b.p.verified) - Number(a.p.verified);
      return (b.p.used_count || 0) - (a.p.used_count || 0);
    });

    const limit = Math.min(Number(query.limit) || 40, 200);
    return {
      total: scored.length,
      results: scored.slice(0, limit).map(({ p, score }) => ({
        code: p.code, title: p.title, kind: p.kind, source: p.source,
        category: p.category, cve: p.cve, component: p.component,
        versions: p.versions, verified: Number(p.verified), used_count: p.used_count || 0,
        score: score || undefined,
      })),
    };
  }

  update(code, patch = {}) {
    const d = this._load();
    const p = d.pocs.find((x) => x.code === code);
    if (!p) throw new Error(`知识库条目不存在：${code}`);
    for (const k of ['title', 'kind', 'source', 'source_url', 'category', 'cve', 'component',
      'versions', 'description', 'content', 'usage', 'tags', 'verified', 'verified_note',
      'engagement', 'asset_target']) {
      if (patch[k] !== undefined) p[k] = k === 'verified' ? (patch[k] ? 1 : 0) : patch[k];
    }
    p.updated_at = nowIso();
    this._save();
    return p;
  }

  markUsed(code, usedOn = '') {
    const d = this._load();
    const p = d.pocs.find((x) => x.code === code);
    if (!p) throw new Error(`知识库条目不存在：${code}`);
    p.used_count = (p.used_count || 0) + 1;
    p.last_used_at = nowIso();
    p.last_used_on = usedOn;
    this._save();
    return { code, used_count: p.used_count };
  }

  remove(code) {
    const d = this._load();
    const i = d.pocs.findIndex((x) => x.code === code);
    if (i < 0) throw new Error(`知识库条目不存在：${code}`);
    d.pocs.splice(i, 1);
    this._save();
    return { removed: code };
  }

  stats() {
    const d = this._load();
    const byKind = {}, byCat = {}, bySource = {};
    let verified = 0, used = 0;
    for (const p of d.pocs) {
      byKind[p.kind] = (byKind[p.kind] || 0) + 1;
      byCat[p.category] = (byCat[p.category] || 0) + 1;
      bySource[p.source] = (bySource[p.source] || 0) + 1;
      if (Number(p.verified)) verified++;
      used += p.used_count || 0;
    }
    return {
      total: d.pocs.length, verified, total_uses: used,
      by_kind: byKind, by_category: byCat, by_source: bySource,
      file: this.file,
    };
  }
}
