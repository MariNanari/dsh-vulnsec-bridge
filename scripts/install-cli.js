/**
 * dsh-vulnsec-bridge 一键安装 CLI（vulnclaw + deepsec）——傻瓜化安装脚本（ESM）。
 *
 * 用途：本机没有 VulnClaw / DeepSec CLI 时，自动完成：
 *   1) 探测系统 Python（venv 基座）
 *   2) 创建独立 venv（默认 <插件目录>/../sec-tools-venv，可用 VULNSEC_VENV 覆盖）
 *   3) 从 jsdelivr CDN 拉取 VulnClaw / DeepSec 源码（PyPI 的 vulnclaw wheel 缺模块，
 *      DeepSec 无 PyPI 包——源码安装是唯一可靠路径）
 *   4) pip 安装（含依赖）并验证 CLI 可用
 *
 * 幂等：venv 已存在且 CLI 可用 → 直接跳过。可重复执行。
 * 用法：node install-cli.js [--venv <路径>]
 */
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url));
// venv 与插件默认一致：<插件目录>/../sec-tools-venv（scripts 的上一级再上一级），
// 与 host 端（src/index.ts 的 DEFAULT_VENV）推导规则完全相同——插件部署在
// 任意位置时两者仍指向同一 venv；VULNSEC_VENV / --venv 可覆盖。
const DEFAULT_VENV = path.join(PLUGIN_DIR, '..', '..', 'sec-tools-venv');
// 源码目录放插件目录旁（<插件目录>/../cli-src），避免沙箱对系统临时目录的读写限制
const SRC_ROOT = path.join(PLUGIN_DIR, '..', '..', 'cli-src');
const CONCURRENCY = 6;
const MAX_BYTES = 15 * 1024 * 1024;

const REPOS = [
  { name: 'VulnClaw', repo: 'Unclecheng-li/VulnClaw', ref: 'main', dir: path.join(SRC_ROOT, 'VulnClaw') },
  { name: 'DeepSec', repo: 'Unclecheng-li/DeepSec', ref: 'main', dir: path.join(SRC_ROOT, 'DeepSec') },
];

// ── 小工具 ──
function log(msg) { console.log('[install] ' + msg); }

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });
  if (r.status !== 0) {
    throw new Error(cmd + ' ' + args.join(' ') + ' 失败: ' + String(r.stderr || r.stdout || '').slice(0, 400));
  }
  return r;
}

function findPython() {
  // 优先已知稳定版路径（本机已验证 Anaconda 3.13 可装 vulnclaw/deepsec）
  const KNOWN = [
    'D:/anaconda3/python.exe',
    'C:/Python313/python.exe',
    'C:/Python312/python.exe',
    'C:/Python311/python.exe',
    'C:/Python310/python.exe',
    'C:/Program Files/Python313/python.exe',
    'C:/Program Files/Python312/python.exe',
  ];
  for (const p of KNOWN) {
    try { if (fs.existsSync(p)) return p; } catch { /* 继续 */ }
  }
  // py 启动器：优先稳定版（3.13-3.10），避免 free-threaded（3.14t）等实验解释器（部分包无 wheel）
  const probes = [];
  for (const v of ['3.14', '3.13', '3.12', '3.11', '3.10']) probes.push(['py', ['-' + v, '-c', 'import sys; print(sys.executable)']]);
  probes.push(['py', ['-3', '-c', 'import sys; print(sys.executable)']]);
  probes.push(['python', ['-c', 'import sys; print(sys.executable)']]);
  probes.push(['python3', ['-c', 'import sys; print(sys.executable)']]);
  for (const [cmd, args] of probes) {
    try {
      const r = spawnSync(cmd, args, { encoding: 'utf8' });
      if (r.status === 0) {
        const p = r.stdout.trim().split('\n').pop();
        if (p && fs.existsSync(p)) return p;
      }
    } catch { /* 下一个 */ }
  }
  return null;
}

// ── jsdelivr 源码下载（文件树 + 并发 + 补漏 + 坏文件修复） ──
function get(url, max = MAX_BYTES) {
  return new Promise((res, rej) => {
    const req = https.get(url, { headers: { 'User-Agent': 'Mozilla/5.0' } }, (r) => {
      if ([301, 302, 303, 307, 308].includes(r.statusCode) && r.headers.location) {
        r.resume();
        return res(get(new URL(r.headers.location, url).href, max));
      }
      if (r.statusCode !== 200) { r.resume(); return rej(new Error('HTTP ' + r.statusCode)); }
      const chunks = [];
      let total = 0;
      r.on('data', (c) => { total += c.length; if (total > max) { req.destroy(); return rej(new Error('too large')); } chunks.push(c); });
      r.on('end', () => res(Buffer.concat(chunks)));
      r.on('aborted', () => rej(new Error('aborted')));
    });
    req.on('error', rej);
    req.setTimeout(30000, () => { req.destroy(); rej(new Error('timeout')); });
  });
}
const enc = (p) => p.split('/').map(encodeURIComponent).join('/');

async function listFiles(repo, ref) {
  const body = await get(`https://data.jsdelivr.com/v1/packages/gh/${repo}@${ref}`, 10 * 1024 * 1024);
  const tree = JSON.parse(body.toString('utf8'));
  const files = [];
  const walk = (n, prefix) => {
    if (n.type === 'file') files.push(prefix + n.name);
    else if (n.files) for (const c of n.files) walk(c, prefix + n.name + '/');
  };
  for (const n of tree.files) walk(n, '');
  return files;
}

async function downloadRepo(repo, ref, target) {
  log(`拉取 ${repo} 源码（jsdelivr CDN）…`);
  const files = await listFiles(repo, ref);
  for (let round = 1; round <= 3; round++) {
    const missing = files.filter((f) => !fs.existsSync(path.join(target, ...f.split('/'))) || fs.statSync(path.join(target, ...f.split('/'))).size === 0);
    if (!missing.length) break;
    log(`下载 ${missing.length} 个文件（第 ${round} 轮）…`);
    let idx = 0;
    const worker = async () => {
      while (idx < missing.length) {
        const f = missing[idx++];
        const url = `https://cdn.jsdelivr.net/gh/${repo}@${ref}/${enc(f)}`;
        const dest = path.join(target, ...f.split('/'));
        try {
          const buf = await get(url);
          fs.mkdirSync(path.dirname(dest), { recursive: true });
          fs.writeFileSync(dest, buf);
        } catch (e) {
          if (round === 1 && process.env.VULNSEC_INSTALL_DEBUG) log('  ⚠ ' + f + ': ' + String(e.message || e).slice(0, 120));
        }
      }
    };
    await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  }
  // 坏文件修复（读第一个字节失败 = 损坏）
  const bad = [];
  for (const f of files) {
    const dest = path.join(target, ...f.split('/'));
    try { fs.readFileSync(dest); } catch { bad.push(f); }
  }
  if (bad.length) {
    log(`修复 ${bad.length} 个损坏文件…`);
    for (const f of bad) {
      try {
        const buf = await get(`https://cdn.jsdelivr.net/gh/${repo}@${ref}/${enc(f)}`);
        fs.writeFileSync(path.join(target, ...f.split('/')), buf);
      } catch { /* 忽略 */ }
    }
  }
  const ok = files.filter((f) => fs.existsSync(path.join(target, ...f.split('/'))));
  log(`${repo}: ${ok.length}/${files.length} 文件就绪`);
}

// ── 主流程 ──
async function main() {
  const venvArg = process.argv.indexOf('--venv');
  const venv = venvArg >= 0 && process.argv[venvArg + 1] ? path.resolve(process.argv[venvArg + 1]) : DEFAULT_VENV;
  const bin = process.platform === 'win32' ? 'Scripts' : 'bin';
  const pyExe = path.join(venv, bin, process.platform === 'win32' ? 'python.exe' : 'python');

  log('目标 venv: ' + venv);

  // 幂等：已可用则跳过
  const vcCli = path.join(venv, bin, process.platform === 'win32' ? 'vulnclaw.exe' : 'vulnclaw');
  const dsCli = path.join(venv, bin, process.platform === 'win32' ? 'deepsec.exe' : 'deepsec');
  if (fs.existsSync(vcCli) && fs.existsSync(dsCli)) {
    log('venv 已存在且 CLI 可用——跳过安装');
    return;
  }

  // 1) 系统 Python → 创建 venv
  if (!fs.existsSync(pyExe)) {
    log('创建 venv（探测系统 Python）…');
    const base = findPython();
    if (!base) {
      throw new Error('未找到 Python——请先安装 Python 3.10+（https://www.python.org/downloads/），或设置 VULNSEC_VENV 指向已有 venv');
    }
    log('系统 Python: ' + base);
    fs.mkdirSync(path.dirname(venv), { recursive: true });
    run(base, ['-m', 'venv', venv]);
    log('venv 创建完成');
  }

  // 2) 下载源码（vulnclaw/deepsec 均需源码安装）
  for (const repo of REPOS) {
    if (!fs.existsSync(path.join(repo.dir, 'pyproject.toml'))) {
      await downloadRepo(repo.repo, repo.ref, repo.dir);
    }
  }

  // 3) pip 安装
  log('安装 vulnclaw（源码）…');
  run(pyExe, ['-m', 'pip', 'install', '--disable-pip-version-check', path.join(SRC_ROOT, 'VulnClaw')]);
  log('安装 deepsec（源码，含 tree-sitter 依赖）…');
  run(pyExe, ['-m', 'pip', 'install', '--disable-pip-version-check', path.join(SRC_ROOT, 'DeepSec')]);

  // 4) 验证
  const v = spawnSync(vcCli, ['--version'], { encoding: 'utf8' });
  const d = spawnSync(dsCli, ['--help'], { encoding: 'utf8' });
  if (v.status !== 0 || !String(v.stdout).trim()) throw new Error('vulnclaw 验证失败');
  if (d.status !== 0 || !String(d.stdout).includes('shield')) throw new Error('deepsec 验证失败');
  log('✅ 安装完成：vulnclaw ' + String(v.stdout).trim() + ' / deepsec 可用（' + venv + '）');
}

main().catch((e) => {
  console.error('[install] FAIL: ' + String(e.message || e));
  console.error('[install] 提示：若下载/网络失败，请用 `node --use-system-ca install-cli.js` 重试（本机代理证书链需要系统 CA），并设置 VULNSEC_INSTALL_DEBUG=1 查看详细错误。');
  process.exit(1);
});