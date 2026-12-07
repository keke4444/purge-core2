#!/usr/bin/env node
/**
 * 安装后提示。不写任何文件、不改任何配置 —— 只告诉用户下一步怎么用。
 *
 * 典型安装：
 *   npm i -g https://github.com/keke4444/purge-core2
 *   npm i -g purge-core2
 *
 * 全局装完会得到两个命令：
 *   purge      命令行（60 个工具 / 规则注入 / 报告）
 *   purge-mcp  MCP server（stdio）
 *
 * 注意：npm 从 git 地址安装时，postinstall 的 cwd 不一定是包根目录，
 * 所以这里全程靠 import.meta.url 定位，不依赖 process.cwd()。
 * 任何异常都必须静默退出 0，否则会让用户误以为装不上。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const quietly = (fn) => {
  try { fn(); } catch { /* 永不阻断安装 */ }
};

quietly(() => {
  const HERE = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.resolve(HERE, '..');

  const isGlobal =
    process.env.npm_config_global === 'true' ||
    process.env.npm_config_global === '1';
  if (!isGlobal) return;

  const tt = process.stdout.isTTY;
  const cyan = (s) => (tt ? `\x1b[36m${s}\x1b[0m` : s);
  const dim = (s) => (tt ? `\x1b[2m${s}\x1b[0m` : s);
  const green = (s) => (tt ? `\x1b[32m${s}\x1b[0m` : s);

  // 关键文件自检
  const need = ['cli/purge.mjs', 'mcp/server.mjs', 'data/tools.mjs', 'skills', 'rules'];
  const missing = need.filter((p) => !fs.existsSync(path.join(ROOT, p)));

  if (missing.length) {
    process.stderr.write(
      `\n[purge-core2] 安装不完整，缺少：${missing.join(', ')}\n` +
      `  如果你是用 git 地址安装的，可能是 npm 打包时 files 字段漏了。\n` +
      `  请到 https://github.com/keke4444/purge-core2/issues 反馈。\n\n`,
    );
    return;
  }

  const mcpPath = path.join(ROOT, 'mcp', 'server.mjs').replace(/\\/g, '/');

  process.stdout.write(`

${green('purge-core2 已全局安装')}

  ${cyan('purge')}        命令行：规则注入 / 60 个工具 / 报告
  ${cyan('purge-mcp')}    MCP server（stdio）

${dim('下一步：')}

  # 看本机装了哪些 agent，以及各读哪个规则文件
  purge hosts

  # 注入破甲规则（新会话生效）
  purge install --host all --preset full

  # 接 MCP 到 Claude / Cursor / Codex 等
  purge mcp install --host all

  # 验证
  purge status
  purge tool list

${dim('给 DSH 或其它 MCP 客户端手写配置时，用这个路径：')}
  ${mcpPath}

${dim('文档：')}https://github.com/keke4444/purge-core2

`);
});