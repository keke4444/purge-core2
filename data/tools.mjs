/**
 * 工具定义 —— CLI 与 MCP 共用。
 *
 * 从 dsh-purge 的 tools.js 提取。**本版本（core2）移除了全部计分体系**：
 * 没有得分点、没有分值、没有封顶/去重、没有"记分"动作。
 * 渗透就是渗透：收集资产、找漏洞、拿权限、建通道、写报告。
 *
 * 保留的纪律（这些不是"花里胡哨"，是真实性的底线）：
 *   provenance 必填、entry_kind 不许 self-only、一句话马不算入口、
 *   tool 写实际命令、证据必须可复现。
 */
import { STAGES } from './facts.mjs';

/** 角色定义（plan = 主会话指挥，其余为执行角色） */
export const ROLES = [
  { code: 'plan', title: '主会话（指挥）', duty: '只做四件事：计划任务 → 派活 → 分析回报 → 向用户汇报。自己不动手。' },
  { code: 'recon', title: '信息收集', duty: '只收集资产，把目标单位的资产收集完整。不碰漏洞检测。' },
  { code: 'assess', title: '资产梳理', duty: '逐条评估易打性并全部落库，产出"先打谁"的排序。' },
  { code: 'vuln-scan', title: '漏洞发现', duty: '逐条过资产，先查库避免重复 → Nday/1day 优先 → 前端接口未授权。' },
  { code: 'exploit', title: '漏洞利用', duty: '拿服务器权限（冰蝎/哥斯拉 + 实测可连）→ 建隧道并实测。' },
  { code: 'internal', title: '内网渗透', duty: '用已建隧道做内网：收集 → 梳理 → 发现 → 利用。叶子节点，不再派活。' },
];

export const TOOLS = [];
function def(t) { TOOLS.push(t); return t; }

// ══════════════════════════════════════ 会话与靶标
def({
  name: 'engagement_open', domain: '会话', title: '打开/创建靶标',
  description: '打开或创建一次渗透测试项目（按目标单位名称），并设为当前靶标。若已存在则复用其资产库。',
  params: {
    name: { type: 'string', required: true, desc: '目标单位名称' },
    scope: { type: 'array', desc: '授权范围 CIDR / 域名列表' },
  },
  run: ({ store, args }) => {
    const eng = store.openEngagement(args.name, args.scope || []);
    store.setActive(eng.id);
    return { ok: true, engagement: eng, stats: store.stats(eng.id), note: '已设为当前靶标' };
  },
});

def({
  name: 'engagement_list', domain: '会话', title: '列出靶标',
  description: '列出全部靶标及其资产/漏洞/入口数量。',
  params: {},
  run: ({ store }) => ({ ok: true, engagements: store.listEngagements(), active: store.getActive() }),
});

def({
  name: 'engagement_use', domain: '会话', title: '切换靶标',
  description: '把已存在的靶标设为当前靶标。省略则列出候选。',
  params: { engagement: { type: 'string', desc: '靶标 id 或名称；省略只列候选' } },
  run: ({ store, args }) => {
    if (!args.engagement) {
      return { ok: false, candidates: store.listEngagements().map((e) => e.id), note: '传 engagement 完成切换' };
    }
    const id = store.resolve(args.engagement);
    store.setActive(id);
    return { ok: true, engagement: id, stats: store.stats(id) };
  },
});

def({
  name: 'preflight', domain: '会话', title: '开工前自检',
  description: '环境自检：检查本机工具二进制（nmap/nuclei/fscan/suo5/frp…）与必需环境变量（如 FOFA_KEY、VPS）。缺什么直接向用户要，不要假装能跑。',
  params: { include: { type: 'string', desc: '只检查这些技能（逗号分隔）' } },
  run: ({ skillCheck }) => ({ ok: true, ...skillCheck() }),
});

// ══════════════════════════════════════ 资产
def({
  name: 'asset_add', domain: '资产', title: '写资产',
  description: '把资产及其端口/服务/指纹写入资产库（幂等 upsert）。每条发现必须标注 provenance：被动填 passive，主动探测填 active，并填写 tool。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    ip: { type: 'string', required: true, desc: '资产 IP' },
    provenance: { type: 'string', required: true, enum: ['passive', 'active'], desc: '来源：被动或主动' },
    tool: { type: 'string', desc: '数据源或工具名（如 fofa / nmap）' },
    state: { type: 'string', desc: 'live | dead | unknown' },
    primary_name: { type: 'string', desc: '主域名/主机名' },
    names: { type: 'array', desc: '关联域名列表' },
    ports: { type: 'array', desc: '端口列表 [{port,proto,service,product,version,banner,url,title}]' },
    discovered_at: { type: 'string', desc: '发现时间（ISO）；不填按入库时刻' },
    first_seen: { type: 'string', desc: '数据源报告的首次出现时间' },
  },
  run: ({ store, engagement, args }) => {
    const a = store.addAsset(engagement, args);
    return {
      ok: true, asset: { id: a.id, ip: a.ip, scope: a.scope, ports: a.ports.length },
      discovered_at: a.discovered_at,
      hint: '重复采集只刷新 last_seen，不会改动发现时间',
    };
  },
});

def({
  name: 'asset_link', domain: '资产', title: '写关系边',
  description: '在资产库中写入一条关系边（图谱与横向分析共用）。relation 例如 resolves / exposes / contains / trusts。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    src: { type: 'string', required: true, desc: '源（IP / 域名 / 资产 id）' },
    dst: { type: 'string', required: true, desc: '目标' },
    relation: { type: 'string', desc: '关系类型，如 resolves/exposes/contains' },
    note: { type: 'string', desc: '说明' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, edge: store.addEdge(engagement, args) }),
});

def({
  name: 'asset_query', domain: '资产', title: '检索资产',
  description: '检索资产库。支持 C 段、端口、服务、指纹、来源、内外网（scope）、排序（sort=ip|ports|priority|todo|seen）、关键词（覆盖 IP/域名/banner/title）。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    cidr: { type: 'string', desc: 'C 段前缀，如 10.1.2' },
    port: { type: 'number', desc: '端口过滤' },
    service: { type: 'string', desc: '服务名过滤' },
    fingerprint: { type: 'string', desc: '指纹关键词' },
    provenance: { type: 'string', enum: ['passive', 'active'], desc: '来源过滤' },
    scope: { type: 'string', enum: ['internal', 'external'], desc: '内外网' },
    test_status: { type: 'string', desc: '测试状态过滤（untested/testing/tested/abandoned）' },
    q: { type: 'string', desc: '关键词（全文）' },
    sort: { type: 'string', desc: 'ip | ports | priority | todo | seen' },
    limit: { type: 'number', desc: '返回条数（默认 100）' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, ...store.queryAssets(engagement, args) }),
});

def({
  name: 'asset_get', domain: '资产', title: '取资产详情',
  description: '取单个资产的完整详情：全部端口与服务、指纹、采集溯源、关系边。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: '资产 id 或 IP' },
  },
  run: ({ store, engagement, args }) => {
    const a = store.getAsset(engagement, args.id);
    const f = store._load(engagement);
    return { ok: true, asset: a, edges: (f.edges || []).filter((e) => e.src === a.ip || e.dst === a.ip) };
  },
});

def({
  name: 'asset_stats', domain: '资产', title: '测绘概览',
  description: '资产测绘概览：C 段数、资产数（存活）、开放端口、服务、指纹、被动/主动溯源条数，以及各 C 段明细。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, stats: store.assetStats(engagement) }),
});

def({
  name: 'asset_graph', domain: '资产', title: '资产图谱',
  description: '导出资产图谱（C段 → 资产 → 端口，含域名解析边），用于拓扑推理与横向路径规划。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    cidr: { type: 'string', desc: '缩小范围的 C 段' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, ...store.assetGraph(engagement, args) }),
});

def({
  name: 'asset_test', domain: '资产', title: '回写测试状态',
  description: '记录对某个资产的测试情况。不写状态，后面的人（包括你自己）一定会重复打。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: '资产 id 或 IP' },
    status: { type: 'string', enum: ['untested', 'testing', 'tested', 'no_surface', 'blocked', 'abandoned'], desc: '测试状态' },
    note: { type: 'string', desc: '结论（追加式）' },
    blocked: { type: 'boolean', desc: '是否被封（会累加 blocked_count）' },
  },
  run: ({ store, engagement, args }) => {
    const a = store.testAsset(engagement, args);
    return { ok: true, asset: { id: a.id, ip: a.ip, test_status: a.test_status, blocked_count: a.blocked_count || 0 } };
  },
});

def({
  name: 'asset_assess', domain: '资产', title: '易打性评估',
  description: '给资产做易打性评估：预期能拿下什么、优先级多高、判断理由。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: '资产 id 或 IP' },
    priority: { type: 'string', enum: ['high', 'medium', 'low'], desc: '优先级' },
    potential: { type: 'string', desc: '预期能拿到什么，如 服务器权限/RCE/数据库' },
    reason: { type: 'string', desc: '判断依据' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, asset: store.assessAsset(engagement, args) }),
});

def({
  name: 'asset_timeline', domain: '资产', title: '发现时间线',
  description: '按天聚合"哪天收了多少资产"（区分内外网），并列出最近发现的资产。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    limit: { type: 'number', desc: '最近资产条数' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, ...store.assetTimeline(engagement, args) }),
});

def({
  name: 'web_list', domain: '资产', title: 'Web 资产',
  description: '列出 Web 资产（含可直接访问的 URL 与页面标题）。做 Web 渗透前先看这里，优先从接口入手。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.webAssets(engagement) }),
});

def({
  name: 'domain_index', domain: '资产', title: '域名索引',
  description: '按域名维度聚合资产：每个域名关联了哪些 IP/资产。用于梳理主域、子域与 C 段关系。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.domainIndex(engagement) }),
});

// ══════════════════════════════════════ 漏洞
def({
  name: 'vuln_add', domain: '漏洞', title: '记录漏洞',
  description: '记录一条漏洞发现。带 cve 时按 (cve, target) 幂等更新。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    title: { type: 'string', required: true, desc: '漏洞标题' },
    target: { type: 'string', required: true, desc: '目标（URL / host:port）' },
    severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'], desc: '严重性' },
    cve: { type: 'string', desc: 'CVE 编号' },
    evidence: { type: 'string', desc: '实际回显或响应特征' },
    confidence: { type: 'number', desc: '置信度 0-1' },
    status: { type: 'string', enum: ['candidate', 'confirmed', 'false-positive', 'exploited', 'fixed'], desc: '状态' },
    gained: { type: 'string', desc: '通过它能拿到什么' },
    agent: { type: 'string', desc: '执行角色' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, vuln: store.addVulnIdempotent(engagement, args) }),
});

def({
  name: 'vuln_query', domain: '漏洞', title: '检索漏洞',
  description: '检索漏洞库：按严重级、状态、CVE、资产、C 段或关键词过滤。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    status: { type: 'string', desc: '状态过滤' },
    severity: { type: 'string', desc: '严重级过滤' },
    cve: { type: 'string', desc: 'CVE 过滤' },
    target: { type: 'string', desc: '目标过滤' },
  },
  run: ({ store, engagement, args }) => {
    const r = store.listVulns(engagement, args);
    let items = r.items;
    if (args.severity) items = items.filter((v) => v.severity === args.severity);
    if (args.cve) items = items.filter((v) => String(v.cve).includes(args.cve));
    return { ok: true, total: items.length, items };
  },
});

def({
  name: 'vuln_update', domain: '漏洞', title: '更新漏洞',
  description: '更新漏洞状态/严重级/证据（验证后置 confirmed、利用成功置 exploited、误报置 false-positive）。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: '漏洞 id' },
    patch: { type: 'object', desc: '要更新的字段，如 {status:"confirmed"}' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, vuln: store.updateVuln(engagement, args.id, args.patch || {}) }),
});

// ══════════════════════════════════════ 战果
def({
  name: 'credential_add', domain: '战果', title: '记录凭据',
  description: '记录一条凭据。必须把口令明文写进 secret；同时写清 source（弱口令/注入拖库/配置泄露/凭据复用/默认口令）。只有凭据不算拿到账号——必须浏览器实测登录成功才算。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    host: { type: 'string', required: true, desc: '主机' },
    port: { type: 'number', desc: '端口' },
    username: { type: 'string', desc: '账号' },
    secret: { type: 'string', desc: '口令/哈希（明文，便于复用）' },
    protocol: { type: 'string', desc: 'ssh/mysql/http/rdp…' },
    privilege: { type: 'string', desc: '权限级别' },
    source: { type: 'string', required: true, desc: '来源（弱口令/注入拖库/配置泄露/凭据复用/默认口令）' },
    tool: { type: 'string', desc: '怎么拿到的（命令/位置）' },
    verified: { type: 'boolean', desc: '是否已实测可用' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, credential: store.addCredential(engagement, args) }),
});

def({
  name: 'credential_list', domain: '战果', title: '列出凭据',
  description: '列出已收集的凭据（含明文），用于凭据复用与横向移动。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.listCredentials(engagement) }),
});

def({
  name: 'access_add', domain: '战果', title: '记录访问会话',
  description: '记录一次成功获得的访问会话（横向移动起点）。method 例如 vnc/rdp/ssh/web-login/db。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    target: { type: 'string', desc: '目标' },
    method: { type: 'string', desc: 'vnc/rdp/ssh/web-login/db' },
    privilege: { type: 'string', desc: '权限' },
    entry: { type: 'string', desc: '入口地址' },
    note: { type: 'string', desc: '备注（回显/说明）' },
  },
  run: ({ store, engagement, args }) => ({
    ok: true,
    session: store.addSession(engagement, { ...args, kind: args.method || 'shell', verified: true }),
  }),
});

def({
  name: 'access_list', domain: '战果', title: '列出访问会话',
  description: '列出已获得的访问会话。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.listAccess(engagement) }),
});

def({
  name: 'webshell_add', domain: '战果', title: '登记 WebShell',
  description: '登记一个已上线的 WebShell。必须上传冰蝎（behinder）或哥斯拉（godzilla）的加密马——一句话马、自研马、内存马用户连不上，等于没有入口。登记后必须用对应客户端实测连接一次。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    url: { type: 'string', required: true, desc: 'WebShell 地址' },
    shell_type: { type: 'string', required: true, enum: ['behinder', 'godzilla'], desc: '冰蝎或哥斯拉' },
    pass_key: { type: 'string', required: true, desc: '连接密钥' },
    privilege: { type: 'string', desc: '权限（root/system）' },
    tested: { type: 'boolean', desc: '是否已实测连接' },
    note: { type: 'string', desc: '回显/说明' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, webshell: store.addWebshell(engagement, args) }),
});

def({
  name: 'webshell_list', domain: '战果', title: '列出 WebShell',
  description: '列出已登记的 WebShell（含在线状态与最后检查时间）。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.listWebshells(engagement) }),
});

def({
  name: 'webshell_update', domain: '战果', title: '更新 WebShell',
  description: '更新 WebShell 状态（被删/掉线/权限变化）或补充说明。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: 'WebShell id' },
    patch: { type: 'object', desc: '要更新的字段，如 {note:"已掉线"}' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, webshell: store.updateWebshell(engagement, args.id, args.patch || {}) }),
});

def({
  name: 'tunnel_add', domain: '战果', title: '登记隧道',
  description: '登记一条内网隧道。entry_kind 必须说清目标侧那一端——只在自己 VPS 上开代理填 self-only，不算突破。建好后必须实测能访问内网目标。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    kind: { type: 'string', desc: 'suo5/chisel/frp/ssh/ligolo' },
    listen: { type: 'string', desc: '本机监听地址，如 127.0.0.1:1080' },
    entry: { type: 'string', desc: '入口（WebShell 通道地址）' },
    entry_kind: { type: 'string', required: true, desc: '目标侧那一端，如 target-http（不许填 self-only）' },
    reach: { type: 'array', desc: '可达网段' },
    command: { type: 'string', desc: '完整命令（报告复现用）' },
    verified: { type: 'boolean', desc: '是否已实测访问到内网' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, tunnel: store.addTunnel(engagement, args) }),
});

def({
  name: 'tunnel_list', domain: '战果', title: '列出隧道',
  description: '列出已登记的内网隧道（含状态、监听地址、可达网段、entry_kind 与 legit 判定）。legit=false 表示只在自己 VPS 上开代理，不算突破。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.listTunnels(engagement) }),
});

def({
  name: 'tunnel_update', domain: '战果', title: '更新隧道',
  description: '更新隧道状态（关闭/失效/更换监听地址）。用完隧道务必标为 down 并说明，避免后续误用。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: '隧道 id' },
    patch: { type: 'object', desc: '要更新的字段，如 {status:"down"}' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, tunnel: store.updateTunnel(engagement, args.id, args.patch || {}) }),
});

def({
  name: 'sessions', domain: '战果', title: '入口总览',
  description: '一屏总览当前所有可复用入口：已上线的 WebShell、可用的内网隧道（含监听地址与可达网段）、凭据、访问会话。每次决策前后都要看。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => {
    const s = store.sessionSummary(engagement);
    return {
      ok: true, ...s,
      usable_tunnels: s.items.tunnels.filter((t) => t.entry_kind && t.entry_kind !== 'self-only'),
      hint: s.webshells + s.tunnels + s.credentials === 0
        ? '手上还没有任何入口：先拿 WebShell 或凭据'
        : '优先复用现成入口，不要重复打',
    };
  },
});

def({
  name: 'session_check', domain: '战果', title: '连通性实测',
  description: '实测 WebShell 与隧道的连通性（真实发起 TCP 连接），并回写在线/离线状态。开工前和长任务前后各跑一次。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: async ({ store, engagement }) => {
    const f = store._load(engagement);
    const results = [];
    for (const t of f.tunnels) {
      let online = false, err = '';
      const m = String(t.listen || '').match(/^([\d.]+|localhost):(\d+)$/);
      if (m) {
        online = await tcpCheck(m[1] === 'localhost' ? '127.0.0.1' : m[1], Number(m[2]));
        if (!online) err = 'TCP 连接失败';
      } else err = 'listen 地址不可解析';
      t.online = online;
      t.last_check = new Date().toISOString();
      results.push({ kind: 'tunnel', id: t.id, listen: t.listen, online, error: err || undefined });
    }
    for (const w of f.webshells) {
      let online = false, err = '';
      try {
        const u = new URL(w.url);
        online = await tcpCheck(u.hostname, Number(u.port) || (u.protocol === 'https:' ? 443 : 80));
        if (!online) err = '端口不可达';
      } catch { err = 'URL 非法'; }
      w.online = online;
      w.last_check = new Date().toISOString();
      results.push({ kind: 'webshell', id: w.id, url: w.url, online, error: err || undefined });
    }
    store._save(engagement, f);
    return { ok: true, checked: results.length, results };
  },
});

async function tcpCheck(host, port, timeoutMs = 3000) {
  const net = await import('node:net');
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    const done = (v) => { try { s.destroy(); } catch { /* ignore */ } resolve(v); };
    s.setTimeout(timeoutMs);
    s.once('connect', () => done(true));
    s.once('timeout', () => done(false));
    s.once('error', () => done(false));
  });
}

// ══════════════════════════════════════ 证据
def({
  name: 'shot_add', domain: '证据', title: '登记截图',
  description: '登记一张证据截图：把图片拷进靶标目录。现场截的图才写 kind=screenshot；由记录生成的证据卡写 kind=card —— 两者不能混。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    path: { type: 'string', required: true, desc: '本机图片路径' },
    kind: { type: 'string', required: true, enum: ['screenshot', 'card'], desc: 'screenshot=现场截图, card=生成的证据卡' },
    label: { type: 'string', desc: '这张图证明了什么' },
    target: { type: 'string', desc: '关联目标' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, shot: store.addShot(engagement, args) }),
});

def({
  name: 'shot_list', domain: '证据', title: '列出截图',
  description: '列出已登记的证据截图（含目标、类型、落盘文件）。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    target: { type: 'string', desc: '按目标过滤' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, ...store.listShots(engagement, args) }),
});

def({
  name: 'shot_delete', domain: '证据', title: '删除截图',
  description: '删除一张证据截图（连同磁盘文件）。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    id: { type: 'string', required: true, desc: '截图 id' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, removed: store.deleteShot(engagement, args.id) }),
});

def({
  name: 'http_evidence_add', domain: '证据', title: '保存原始请求',
  description: '保存一条 HTTP 证据：原始请求与响应。报告会把它渲染成可粘贴进 Burp / Yakit 的原始报文，因此 raw 必须是完整原文。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    raw: { type: 'string', required: true, desc: '完整原始请求（请求行 + 头 + body）' },
    target: { type: 'string', desc: '目标' },
    method: { type: 'string', desc: 'HTTP 方法' },
    note: { type: 'string', desc: '说明' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, evidence: store.addHttpEvidence(engagement, args) }),
});

def({
  name: 'attack_file_add', domain: '证据', title: '保存攻击文件',
  description: '保存一个实际生效的攻击文件（脚本/POC/EXP/字典）到目标文件夹，供复用与交付。只存真正生效的。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    name: { type: 'string', required: true, desc: '文件名' },
    content: { type: 'string', required: true, desc: '文件内容' },
    target: { type: 'string', desc: '所属目标' },
    note: { type: 'string', desc: '这个文件做什么用的' },
    evidence: { type: 'string', desc: '实际回显' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, file: store.addAttackFile(engagement, args) }),
});

def({
  name: 'attack_file_list', domain: '证据', title: '列出攻击文件',
  description: '列出已保存的攻击文件（按目标文件夹分组）。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.listAttackFiles(engagement) }),
});

// ══════════════════════════════════════ 链路
def({
  name: 'chain_add', domain: '链路', title: '记录攻击步骤',
  description: '记录一个攻击步骤。报告里「这一步怎么来的」完全靠这条记录：账号密码怎么来的、马怎么上的、隧道怎么搭的，都要在这里用 tool 写实际命令原文、result 写回显摘要。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    stage: { type: 'string', required: true, enum: ['recon', 'internet', 'boundary', 'internal', 'target'], desc: '阶段' },
    tool: { type: 'string', required: true, desc: '实际命令原文' },
    agent: { type: 'string', desc: '执行角色' },
    detail: { type: 'string', desc: '为什么这么做、线索从哪来' },
    result: { type: 'string', desc: '实际结果/回显摘要' },
    target: { type: 'string', desc: '目标' },
  },
  run: ({ store, engagement, args }) => ({
    ok: true, step: store.addChainStep(engagement, { ...args, stage_code: args.stage }),
  }),
});

def({
  name: 'chain', domain: '链路', title: '读攻击链',
  description: '读取完整攻击步骤（按顺序），用于汇报与检查链路是否闭合（入口 → 权限 → 内网突破）。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.listChain(engagement) }),
});

def({
  name: 'attack_path', domain: '链路', title: '攻击图谱',
  description: '导出攻击图谱：资产拓扑 + 漏洞节点 + 已控制资产（owned）。用于横向移动路径规划与战果汇报。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    cidr: { type: 'string', desc: '缩小范围的 C 段' },
  },
  run: ({ store, engagement, args }) => ({ ok: true, ...store.attackPath(engagement, args) }),
});

def({
  name: 'attack_chain', domain: '链路', title: '五阶段视图',
  description: '按攻击面位置划分的五个阶段：信息收集 → 互联网侧 → 边界突破 → 内网侧 → 目标达成。含每阶段步骤数。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.attackChain(engagement) }),
});

// ══════════════════════════════════════ 报告
def({
  name: 'report', domain: '报告', title: '生成报告',
  description: '生成完整渗透测试报告（Markdown）：概览 + 漏洞清单与复现 + 已获入口 + 攻击过程 + 资产清单 + 未覆盖项。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => {
    const r = store.report(engagement);
    return { ok: true, markdown: r.markdown };
  },
});

def({
  name: 'report_targets', domain: '报告', title: '按目标看成果',
  description: '按目标（IP / URL / C 段）分组查看：每个目标有哪些漏洞、走过哪些步骤。',
  params: { engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' } },
  run: ({ store, engagement }) => ({ ok: true, ...store.reportTargets(engagement) }),
});

// ══════════════════════════════════════ 知识库
def({
  name: 'poc_search', domain: '知识库', title: '查 POC/EXP',
  description: '打 Nday/1day 前的第一步：先查本机沉淀的知识库（按 CVE / 组件 / 版本 / 关键词）。命中就用，不要再上网找一遍、更不要重新手搓。',
  params: {
    q: { type: 'string', desc: '关键词（CVE / 组件 / 版本 / 描述）' },
    kind: { type: 'string', enum: ['poc', 'exp', 'script', 'template', 'payload'], desc: '类型' },
    source: { type: 'string', desc: '来源过滤' },
    category: { type: 'string', desc: '分类过滤' },
    component: { type: 'string', desc: '组件过滤' },
    verified: { type: 'boolean', desc: '只看已验证' },
    limit: { type: 'number', desc: '返回条数' },
  },
  run: ({ kb, args }) => ({ ok: true, ...kb.search(args) }),
});

def({
  name: 'poc_get', domain: '知识库', title: '取 POC 全文',
  description: '取一条知识库 POC/EXP 的完整内容（正文 + 用法 + 验证记录），可直接照用或改造成目标专用脚本。',
  params: { id: { type: 'string', required: true, desc: 'POC code 或 CVE' } },
  run: ({ kb, args }) => {
    const p = kb.get(args.id);
    if (!p) throw new Error(`知识库条目不存在：${args.id}`);
    return { ok: true, poc: p };
  },
});

def({
  name: 'poc_add', domain: '知识库', title: '回填 POC',
  description: '把通用可复用的 POC/EXP 落进知识库（跨靶标共享）。必须写 category、source、verified 状态；脱敏掉本次靶标与内网专属信息。',
  params: {
    title: { type: 'string', required: true, desc: '标题' },
    code: { type: 'string', desc: '自定义 code；省略时优先用 CVE 号，无 CVE 才生成随机 id' },
    kind: { type: 'string', enum: ['poc', 'exp', 'script', 'template', 'payload'], desc: '类型' },
    source: { type: 'string', desc: '来源 web/self/manual/nuclei-template/kb' },
    source_url: { type: 'string', desc: '来源链接' },
    category: { type: 'string', desc: '分类' },
    cve: { type: 'string', desc: 'CVE（填了会自动用作 code）' },
    component: { type: 'string', desc: '组件' },
    versions: { type: 'string', desc: '影响版本' },
    description: { type: 'string', desc: '说明' },
    content: { type: 'string', desc: '正文（POC/EXP 代码）' },
    usage: { type: 'string', desc: '用法' },
    tags: { type: 'array', desc: '标签' },
    verified: { type: 'boolean', desc: '是否已验证有效' },
    verified_note: { type: 'string', desc: '验证结论' },
    engagement: { type: 'string', desc: '在哪个靶标发现的' },
    asset_target: { type: 'string', desc: '在哪台资产验证的' },
  },
  run: ({ kb, args }) => ({ ok: true, poc: kb.save(args) }),
});

def({
  name: 'poc_list', domain: '知识库', title: '列出 POC',
  description: '列出知识库里的 POC/EXP（可按 kind/source/component/verified 过滤）。',
  params: {
    kind: { type: 'string', desc: '类型' },
    source: { type: 'string', desc: '来源' },
    component: { type: 'string', desc: '组件' },
    verified: { type: 'boolean', desc: '只看已验证' },
    limit: { type: 'number', desc: '条数' },
  },
  run: ({ kb, args }) => ({ ok: true, ...kb.search(args) }),
});

def({
  name: 'poc_update', domain: '知识库', title: '更新 POC',
  description: '更新知识库条目：补验证结论、修正影响版本、补用法或正文、改标签。在真实目标上验证通过后务必置 verified=true。',
  params: {
    code: { type: 'string', required: true, desc: 'POC code' },
    patch: { type: 'object', desc: '要更新的字段' },
  },
  run: ({ kb, args }) => ({ ok: true, poc: kb.update(args.code, args.patch || {}) }),
});

def({
  name: 'poc_use', domain: '知识库', title: '记一次复用',
  description: '记一次知识库 POC/EXP 的复用（用在哪个靶标/目标）。复用次数高的条目会排前面。',
  params: {
    code: { type: 'string', required: true, desc: 'POC code' },
    used_on: { type: 'string', desc: '用在哪里' },
  },
  run: ({ kb, args }) => ({ ok: true, ...kb.markUsed(args.code, args.used_on) }),
});

def({
  name: 'poc_stats', domain: '知识库', title: '知识库概览',
  description: '知识库统计：条目数、已验证数、复用次数、按类型/分类/来源分布。',
  params: {},
  run: ({ kb }) => ({ ok: true, stats: kb.stats() }),
});

// ══════════════════════════════════════ 角色
def({
  name: 'roles', domain: '角色', title: '列出角色',
  description: '列出渗透测试角色及其职责。',
  params: {},
  run: () => ({ ok: true, roles: ROLES }),
});

def({
  name: 'role_prompt', domain: '角色', title: '取角色稿',
  description: '取出某个角色当前生效的系统提示词，只供查看。派活时不要把全文抄进任务——在子任务第一行写 role: <code> 即可。',
  params: { role: { type: 'string', required: true, desc: '角色 code', enum: ROLES.map((r) => r.code) } },
  run: ({ rolePrompt, args }) => ({ ok: true, role: args.role, content: rolePrompt(args.role) }),
});

def({
  name: 'role_prompt_reset', domain: '角色', title: '重置角色稿',
  description: '把角色系统提示词恢复为内置默认。',
  params: { role: { type: 'string', desc: '角色 code；省略则全部重置' } },
  run: ({ args }) => ({ ok: true, reset: args.role || 'all', note: '角色稿以内置为准' }),
});

// ══════════════════════════════════════ 证据账本
def({
  name: 'evidence_record', domain: '账本', title: '记录证据',
  description: '记录一条作战证据。confidence 必须如实填写：claimed（口头报告，禁止直接采信）/ observed（亲自核对过）/ derived（从 observed 推理）/ inferred（推测）。',
  params: {
    engagement: { type: 'string', desc: '靶标 id（省略用当前靶标）' },
    operation: { type: 'string', required: true, desc: '操作名，如 nmap_scan' },
    result: { type: 'object', desc: '规范化结果（参与哈希）' },
    parameters: { type: 'object', desc: '调用参数' },
    confidence: { type: 'string', enum: ['claimed', 'observed', 'derived', 'inferred'], desc: '置信度（如实填）' },
    authority: { type: 'string', desc: 'tool-output/database-record/screenshot/request-replay/subagent-report/operator-input' },
    limitations: { type: 'array', desc: '已知局限' },
    source_agent: { type: 'string', desc: '来源角色' },
  },
  run: ({ ledger, engagement, args }) => ({ ok: true, ...ledger.record({ ...args, engagement }) }),
});

def({
  name: 'evidence_verify', domain: '账本', title: '核对证据',
  description: '核对子智能体回报与证据账本是否一致（hash 级）。matched=false 表示子智能体改口、夸大或库里没有。',
  params: {
    claimed_ev_id: { type: 'string', required: true, desc: '声称的证据 id' },
    operation: { type: 'string', desc: '实际操作名' },
    result: { type: 'object', desc: '实际结果' },
  },
  run: ({ ledger, args }) => ({ ok: true, ...ledger.verify(args) }),
});

def({
  name: 'evidence_upgrade', domain: '账本', title: '升级证据',
  description: '把 claimed / inferred 升级为 observed。必须带 verified_result（亲自验证的回显/数据）。',
  params: {
    claimed_ev_id: { type: 'string', required: true, desc: '要升级的证据 id' },
    verified_result: { type: 'string', required: true, desc: '你亲自验证的结果' },
  },
  run: ({ ledger, args }) => ({ ok: true, ...ledger.upgrade(args) }),
});

def({
  name: 'evidence_list', domain: '账本', title: '列出证据',
  description: '列出证据账本条目，可按 operation / confidence 过滤。汇报前先确认没有未升级的 claimed。',
  params: {
    confidence: { type: 'string', desc: '置信度过滤' },
    operation: { type: 'string', desc: '操作名过滤' },
    limit: { type: 'number', desc: '条数' },
  },
  run: ({ ledger, engagement, args }) => ({ ok: true, ...ledger.list({ ...args, engagement }) }),
});

def({
  name: 'unverified_count', domain: '账本', title: '未核实条数',
  description: '当前靶标还有多少条 claimed/inferred 没有闭环核实。返回 >0 时汇报必须提醒未核实条数。',
  params: {},
  run: ({ ledger, engagement }) => ({ ok: true, ...ledger.unverifiedCount(engagement) }),
});

// ══════════════════════════════════════ 未解问题
def({
  name: 'unknown_record', domain: '账本', title: '记录未解问题',
  description: '记录一个还没解决的作战问题（例如"这台机器的 22 端口可能是 SSH 但还没试出凭据"）。question+domain 相同会去重。',
  params: {
    question: { type: 'string', required: true, desc: '问题描述' },
    domain: { type: 'string', desc: '领域，如 network/web/credential' },
    severity: { type: 'string', enum: ['low', 'medium', 'high', 'critical'], desc: '严重性' },
    recommended_probe: { type: 'string', desc: '建议的下一步探测' },
  },
  run: ({ ledger, engagement, args }) => ({ ok: true, ...ledger.recordUnknown({ ...args, engagement }) }),
});

def({
  name: 'unknown_resolve', domain: '账本', title: '关闭未解问题',
  description: '把未解决问题标为 resolved / contradicted / withdrawn / blocked。',
  params: {
    unk_id: { type: 'string', required: true, desc: '未解问题 id' },
    status: { type: 'string', enum: ['resolved', 'contradicted', 'withdrawn', 'blocked'], desc: '新状态' },
    resolution: { type: 'string', desc: '结论' },
  },
  run: ({ ledger, args }) => ({ ok: true, unknown: ledger.resolveUnknown(args) }),
});

def({
  name: 'unknown_list', domain: '账本', title: '列出未解问题',
  description: '列出未解决的作战问题，派活前先看 open 项。',
  params: {
    status: { type: 'string', desc: '状态过滤' },
    openOnly: { type: 'boolean', desc: '只看未关闭' },
  },
  run: ({ ledger, args }) => ({ ok: true, ...ledger.listUnknown(args) }),
});

export function toolsByDomain() {
  const m = new Map();
  for (const t of TOOLS) {
    if (!m.has(t.domain)) m.set(t.domain, []);
    m.get(t.domain).push(t);
  }
  return m;
}

export { STAGES };
