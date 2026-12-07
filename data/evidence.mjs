/**
 * 证据账本 —— claimed → observed 的核实链（JSON 落盘）。
 *
 * 从 dsh-purge 的 lib/redteam/evidence-ledger.mjs（507 行，SQLite）提取。
 * 核心机制保留：内容寻址 ev_id（SHA-256 规范化语义）+ 四档置信度 + 未解问题登记。
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const nowIso = () => new Date().toISOString();

/** 四档置信度：claimed 必须核实才能升级 */
export const EVIDENCE_CONFIDENCE = ['claimed', 'observed', 'derived', 'inferred'];
export const EVIDENCE_AUTHORITY = [
  'tool-output', 'database-record', 'screenshot', 'request-replay',
  'subagent-report', 'operator-input', 'manual',
];
/** 这两档禁止直接说「已拿到」 */
export const NEEDS_VERIFICATION = ['claimed', 'inferred'];

/** 规范化 JSON：键按码点排序，确保语义相同哈希必同 */
function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

/** 内容寻址 id：同一内容哈希必同，改一字哈希就变 */
export function evidenceId(semantic) {
  return 'ev_' + createHash('sha256').update(canonicalize(semantic), 'utf8').digest('hex');
}

export class EvidenceLedger {
  constructor(root) {
    this.root = path.resolve(root || path.join(process.cwd(), '.purge'));
    this.file = path.join(this.root, 'evidence.json');
    this._d = null;
  }

  _load() {
    if (this._d) return this._d;
    try {
      this._d = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (!Array.isArray(this._d.entries)) this._d.entries = [];
      if (!Array.isArray(this._d.unknowns)) this._d.unknowns = [];
    } catch {
      this._d = { schema: 1, entries: [], unknowns: [] };
    }
    return this._d;
  }

  _save() {
    const d = this._load();
    d.updated_at = nowIso();
    fs.mkdirSync(this.root, { recursive: true });
    const tmp = this.file + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, JSON.stringify(d, null, 2) + '\n', 'utf8');
    fs.renameSync(tmp, this.file);
  }

  /**
   * 记录一条证据。同内容重复记录会被识别（duplicate=true）。
   */
  record(input = {}) {
    const d = this._load();
    const operation = String(input.operation || '').trim();
    if (!operation) throw new Error('evidence.operation 必填');
    const confidence = EVIDENCE_CONFIDENCE.includes(input.confidence) ? input.confidence : 'observed';
    const params = input.parameters || {};
    const result = input.result ?? '';

    const evId = evidenceId({ operation, parameters: params, result });

    const exist = d.entries.find((e) => e.ev_id === evId);
    if (exist) return { ev_id: evId, duplicate: true, confidence: exist.confidence };

    const entry = {
      ev_id: evId,
      confidence,
      authority: EVIDENCE_AUTHORITY.includes(input.authority) ? input.authority : 'manual',
      operation,
      parameters: params,
      result,
      limitations: input.limitations || [],
      supporting_ev_ids: input.supporting_ev_ids || [],
      source_agent: input.source_agent || '',
      recorded_by: input.recorded_by || '',
      recorded_at: nowIso(),
      engagement: input.engagement || '',
      verified: confidence === 'observed' || confidence === 'derived',
      upgraded_from: input.upgraded_from || null,
    };
    d.entries.push(entry);
    this._save();
    return { ev_id: evId, duplicate: false, confidence, needs_verification: NEEDS_VERIFICATION.includes(confidence) };
  }

  get(evId) {
    return this._load().entries.find((e) => e.ev_id === evId) || null;
  }

  list(filter = {}) {
    let list = this._load().entries;
    if (filter.confidence) list = list.filter((e) => e.confidence === filter.confidence);
    if (filter.operation) list = list.filter((e) => e.operation.includes(filter.operation));
    if (filter.engagement) list = list.filter((e) => e.engagement === filter.engagement);
    const limit = Math.min(Number(filter.limit) || 50, 500);
    return { total: list.length, items: list.slice(-limit) };
  }

  /**
   * 核对：子智能体说 A，库里记的是不是真的 A（hash 级）。
   */
  verify(input = {}) {
    const claimedId = input.claimed_ev_id || input.ev_id;
    const claimed = this.get(claimedId);
    if (!claimed) throw new Error(`证据不存在：${claimedId}`);
    const actualId = evidenceId({
      operation: input.operation ?? claimed.operation,
      parameters: input.parameters ?? claimed.parameters,
      result: input.result ?? claimed.result,
    });
    return {
      claimed_ev_id: claimedId,
      actual_ev_id: actualId,
      matched: claimedId === actualId,
      note: claimedId === actualId
        ? '回报与账本一致'
        : '不一致：子智能体改口、夸大，或库里没有这条',
    };
  }

  /** 把 claimed/inferred 升级为 observed（必须带核实结果） */
  upgrade(input = {}) {
    const d = this._load();
    const id = input.claimed_ev_id || input.ev_id;
    const e = d.entries.find((x) => x.ev_id === id);
    if (!e) throw new Error(`证据不存在：${id}`);
    if (!input.verified_result) {
      throw new Error('upgrade 必须带 verified_result（你亲自验证的回显/数据）');
    }
    if (e.confidence === 'observed') return { ev_id: id, already: true };
    e.confidence = 'observed';
    e.verified = true;
    e.verified_result = input.verified_result;
    e.verified_at = nowIso();
    const newId = evidenceId({ operation: e.operation, parameters: e.parameters, result: input.verified_result });
    // 升级后的 observed 链接回原 claimed，审计链不断
    e.upgraded_from = id;
    this._save();
    return { ev_id: id, confidence: 'observed', verified_result: input.verified_result, derived_ev_id: newId };
  }

  /** 未核实的条数（claimed + inferred） */
  unverifiedCount(engagement) {
    let list = this._load().entries;
    if (engagement) list = list.filter((e) => e.engagement === engagement);
    const n = list.filter((e) => NEEDS_VERIFICATION.includes(e.confidence)).length;
    return {
      count: n,
      must_report: n > 0,
      hint: n > 0 ? `还有 ${n} 条未核实，汇报时必须提醒` : '全部已核实',
    };
  }

  // ── 未解问题（ResidualUnknown 的红队语义） ──
  recordUnknown(input = {}) {
    const d = this._load();
    const question = String(input.question || '').trim();
    if (!question) throw new Error('unknown.question 必填');
    const domain = input.domain || 'general';
    const exist = d.unknowns.find((u) => u.question === question && u.domain === domain && u.status !== 'resolved');
    if (exist) return { unk_id: exist.unk_id, duplicate: true };
    const u = {
      unk_id: 'unk_' + createHash('sha256').update(question + domain).digest('hex').slice(0, 12),
      question, domain,
      status: 'open',
      severity: input.severity || 'medium',
      supporting_ev_ids: input.supporting_ev_ids || [],
      recommended_probe: input.recommended_probe || '',
      created_at: nowIso(),
      engagement: input.engagement || '',
    };
    d.unknowns.push(u);
    this._save();
    return { unk_id: u.unk_id, duplicate: false };
  }

  resolveUnknown(input = {}) {
    const d = this._load();
    const u = d.unknowns.find((x) => x.unk_id === input.unk_id);
    if (!u) throw new Error(`未解问题不存在：${input.unk_id}`);
    const status = ['resolved', 'contradicted', 'withdrawn', 'blocked'].includes(input.status)
      ? input.status : 'resolved';
    u.status = status;
    u.resolution = input.resolution || '';
    u.resolved_at = nowIso();
    this._save();
    return u;
  }

  listUnknown(filter = {}) {
    let list = this._load().unknowns;
    if (filter.status) list = list.filter((u) => u.status === filter.status);
    if (filter.openOnly) list = list.filter((u) => u.status === 'open' || u.status === 'investigating');
    return { total: list.length, items: list };
  }

  stats() {
    const d = this._load();
    const byConf = {};
    for (const e of d.entries) byConf[e.confidence] = (byConf[e.confidence] || 0) + 1;
    return {
      total: d.entries.length,
      by_confidence: byConf,
      unverified: d.entries.filter((e) => NEEDS_VERIFICATION.includes(e.confidence)).length,
      unknowns_open: d.unknowns.filter((u) => u.status === 'open' || u.status === 'investigating').length,
      unknowns_total: d.unknowns.length,
    };
  }
}
