#!/usr/bin/env node
/**
 * purge MCP server —— 暴露全部工具给任何支持 MCP 的 agent。
 *
 * 零依赖：手写 JSON-RPC 2.0 over stdio（不引 @modelcontextprotocol/sdk）。
 * 协议：2024-11-05（兼容 2025-03-26 / 2025-06-18）
 *
 * 用法：
 *   node mcp/server.mjs                # stdio（agent 拉起）
 *   node mcp/server.mjs --selftest     # 自检
 *   node mcp/server.mjs --list          # 打印工具清单
 */
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

import { ToolRunner, TOOLS, toolsByDomain } from '../data/runner.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const VERSION = (() => {
  try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version; }
  catch { return '0.0.0'; }
})();

const PROTOCOL = '2024-11-05';
const SUPPORTED_PROTOCOLS = ['2024-11-05', '2025-03-26', '2025-06-18'];
const DATA_ROOT = process.env.PURGE_ROOT || path.join(os.homedir(), '.purge');
const ENGAGEMENT = process.env.PURGE_ENGAGEMENT || '';

const runner = new ToolRunner({ dataRoot: DATA_ROOT, engagement: ENGAGEMENT });

/** 工具定义 → MCP inputSchema */
function inputSchemaOf(t) {
  const properties = {};
  const required = [];
  for (const [k, spec] of Object.entries(t.params || {})) {
    if (spec.type === 'object') properties[k] = { type: 'object', description: spec.desc || '' };
    else if (spec.type === 'array') properties[k] = { type: 'array', description: spec.desc || '', items: { type: 'string' } };
    else if (spec.type === 'number') properties[k] = { type: 'number', description: spec.desc || '' };
    else if (spec.type === 'boolean') properties[k] = { type: 'boolean', description: spec.desc || '' };
    else {
      properties[k] = { type: 'string', description: spec.desc || '' };
      if (spec.enum) properties[k].enum = spec.enum;
    }
    if (spec.required) required.push(k);
  }
  return { type: 'object', properties, required, additionalProperties: false };
}

const MCP_TOOLS = TOOLS.map((t) => ({
  name: t.name,
  description: `[${t.domain}] ${t.description}`,
  inputSchema: inputSchemaOf(t),
}));

// ───────────────────────────────────────── JSON-RPC
function send(msg) { process.stdout.write(JSON.stringify(msg) + '\n'); }
function reply(id, result) { send({ jsonrpc: '2.0', id, result }); }
function replyErr(id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message } }); }

async function handle(req) {
  const { id, method, params } = req || {};

  if (method === 'initialize') {
    const want = params?.protocolVersion;
    const version = SUPPORTED_PROTOCOLS.includes(want) ? want : PROTOCOL;
    return reply(id, {
      protocolVersion: version,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: 'purge-core', version: VERSION },
      instructions:
        '渗透测试工具集（破甲规则 + 事实库）。开工流程：' +
        '① preflight 自检环境 → ② engagement_open 建靶标 → ' +
        '③ asset_add 写资产（必须标 provenance）→ ④ asset_assess 排优先级 → ' +
        '⑤ vuln_add 记漏洞 → ⑥ chain_add 记攻击步骤（tool 写实际命令）→ ⑦ report 出报告。' +
        '纪律：没落库的发现 = 没发生；只有凭据不算拿到账号；entry_kind 不许 self-only；' +
        '一句话马不算入口；证据必须可复现。',
    });
  }

  if (method === 'notifications/initialized' || method === 'initialized') return;

  if (method === 'tools/list') return reply(id, { tools: MCP_TOOLS });

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    const r = await runner.call(name, args);
    if (!r.ok) {
      return reply(id, { content: [{ type: 'text', text: `错误：${r.error}` }], isError: true });
    }
    return reply(id, {
      content: [{ type: 'text', text: JSON.stringify(r.data, null, 2) }],
      isError: false,
    });
  }

  if (method === 'ping') return reply(id, {});
  if (method === 'prompts/list') return reply(id, { prompts: [] });
  if (method === 'resources/list') return reply(id, { resources: [] });

  if (id !== undefined) replyErr(id, -32601, `未支持的方法：${method}`);
}

// ───────────────────────────────────────── 入口
if (process.argv.includes('--selftest')) {
  console.log(`purge-core MCP server v${VERSION}`);
  console.log(`协议：${PROTOCOL}（兼容 ${SUPPORTED_PROTOCOLS.join(' / ')}）`);
  console.log(`数据根：${DATA_ROOT}`);
  console.log(`工具数：${MCP_TOOLS.length}`);
  console.log('');
  const byDomain = toolsByDomain();
  for (const [d, list] of byDomain) {
    console.log(`  [${d}] ${list.length} 个`);
  }
  console.log('');
  let bad = 0;
  for (const t of MCP_TOOLS) {
    if (t.inputSchema?.type !== 'object') { console.log(`  ✗ ${t.name} inputSchema 必须是 object`); bad++; }
    if (!t.description || t.description.length < 8) { console.log(`  ✗ ${t.name} description 太短`); bad++; }
    for (const [k, v] of Object.entries(t.inputSchema.properties || {})) {
      if (!v.type) { console.log(`  ✗ ${t.name}.${k} 缺 type`); bad++; }
      if (!v.description) { console.log(`  ⚠ ${t.name}.${k} 缺 description`); }
    }
  }
  // 工具名唯一
  const names = MCP_TOOLS.map((t) => t.name);
  if (new Set(names).size !== names.length) { console.log('  ✗ 工具名有重复'); bad++; }
  console.log(bad === 0 ? '✓ 全部工具 schema 合法、名称唯一' : `✗ ${bad} 处问题`);
  process.exit(bad === 0 ? 0 : 1);
}

if (process.argv.includes('--list')) {
  const byDomain = toolsByDomain();
  for (const [d, list] of byDomain) {
    console.log(`\n[${d}]`);
    for (const t of list) {
      const req = Object.entries(t.params || {}).filter(([, s]) => s.required).map(([k]) => k);
      console.log(`  ${t.name.padEnd(22)} ${t.title.padEnd(16)} ${req.length ? '必填: ' + req.join(',') : ''}`);
    }
  }
  console.log(`\n共 ${TOOLS.length} 个工具`);
  process.exit(0);
}

// stdio 主循环
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    let req;
    try { req = JSON.parse(line); }
    catch { replyErr(null, -32700, 'JSON 解析失败'); continue; }
    Promise.resolve()
      .then(() => handle(req))
      .catch((e) => { if (req?.id !== undefined) replyErr(req.id, -32603, String(e?.message || e)); });
  }
});
process.stdin.on('end', () => process.exit(0));

process.stderr.write(`[purge-mcp] ready v${VERSION} tools=${TOOLS.length} root=${DATA_ROOT}\n`);
