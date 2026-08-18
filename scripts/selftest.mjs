/**
 * dsh-vulnsec-bridge 部署自检（升级 DSH / 安装后建议运行）：
 *
 *   node scripts/selftest.mjs
 *
 * 用 mock 上下文调用宿主 apply()，验证两种场景：
 *   1) 完整服务注入 → 全部工具与 Web API 路由注册成功；
 *   2) 服务缺失（模拟未来 DSH 版本 API 变化/改名）→ apply 不抛错，
 *      以「降级」方式存活（绝不导致 fiber 失败 / DSH 启动崩溃）。
 */
import { apply } from '../lib/index.js';

const results = [];
function check(name, ok, detail = '') {
  results.push({ name, ok });
  console.log(`${ok ? '✅' : '❌'} ${name}${detail ? ' — ' + detail : ''}`);
}

// ── 场景 1：完整服务注入 ──
const registered = [];
const routes = [];
const disposers = [];
const toolsSvc = {
  register(def) { registered.push(def); return () => {}; },
};
const subprocessSvc = {
  spawn() { throw new Error('apply 阶段不应真正 spawn'); },
};
const webServerSvc = {
  register(route) { routes.push(route); return () => {}; },
};
const fullCtx = {
  get(name) {
    return { tools: toolsSvc, subprocess: subprocessSvc, webServer: webServerSvc }[name] ?? null;
  },
  // cordis 语义：effect 回调立即执行一次，返回值作为清理函数
  effect(cb) {
    const dispose = cb();
    if (typeof dispose === 'function') disposers.push(dispose);
  },
  on() {},
};

let threw = null;
try { apply(fullCtx); } catch (e) { threw = e; }
check('场景1: 完整服务 apply 不抛错', threw === null, threw?.message ?? '');
check('场景1: 工具注册数 >= 18', registered.length >= 18, `实际 ${registered.length} 个`);
check('场景1: Web API 路由已注册', routes.length === 1, `实际 ${routes.length} 个`);
const names = registered.map((d) => d.name);
for (const expect of ['sec_tools_status', 'sec_tools_install', 'vulnclaw_run', 'deepsec_shield_scan', 'deepsec_spear_run', 'deepsec_audit_all']) {
  check(`场景1: 工具 ${expect} 在列`, names.includes(expect));
}

// ── 场景 2：服务全部缺失（模拟未来版本 API 变化）──
threw = null;
try { apply({}); } catch (e) { threw = e; }
check('场景2: 空 ctx apply 不抛错（降级存活）', threw === null, threw?.message ?? '');

// ── 场景 3：部分服务（有 tools、无 subprocess/webServer）──
threw = null;
try {
  apply({
    get(name) { return name === 'tools' ? toolsSvc : null; },
    effect(cb) {
      const dispose = cb();
      if (typeof dispose === 'function') disposers.push(dispose);
    },
    on() {},
  });
} catch (e) { threw = e; }
check('场景3: 仅 tools 可用时 apply 不抛错（工具注册、runner 降级）', threw === null, threw?.message ?? '');

const failed = results.filter((r) => !r.ok);
console.log(`\n自检完成：${results.length - failed.length}/${results.length} 通过`);
process.exit(failed.length ? 1 : 0);
