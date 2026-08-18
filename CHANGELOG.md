# 修改记录（Changelog）

## v0.2.1（2026-08-18）——修复：安全工具台空白 / 打不开

### 变更对比（相对 v0.2.0）

| 文件 | v0.2.0（旧） | v0.2.1（新） | 说明 |
|---|---|---|---|
| `src/client/index.tsx` | `mkBtn` 定义在 `buildWorkbench()` 中第 269 行，但第 237 行「⚡ 一键安装 CLI」按钮**立即调用**了它 | `mkBtn` 定义上移至函数顶部（所有调用点之前） | **修复 TDZ（暂时性死区）**：`const` 声明不提升，调用早于初始化即抛 `ReferenceError: Cannot access 'mkBtn' before initialization` → `buildWorkbench()` 一执行就失败 → 设置页签与侧边栏面板全部空白、无法打开 |
| `lib/client.js` | 旧构建产物 | tsdown 重建（包含 mkBtn 顺序修复） | 浏览器刷新（F5）后自动拉取新 bundle（`cache-control: no-cache`），无需重启 DSH |
| `README.md` | 旧版 | 重写 | 优化文档结构；新增「下载与安装」正确方式、仓库文件结构注脚表 |
| `CHANGELOG.md` | — | 新增 | 修改对比记录 |

### 修复详情

- **现象**：恢复原配置并重启 DSH 后，设置 → 「安全工具台」页签空白；侧边栏「⛨ 安全工具台」入口打不开。
- **根因**：`buildWorkbench()` 中 `const mkBtn = ...`（按钮工厂）声明在函数体后段（第 269 行），而函数体前段（第 237 行）创建「一键安装 CLI」按钮时立即调用 `mkBtn(...)`。`const`/`let` 存在暂时性死区（TDZ），初始化之前访问即抛异常，整个页面构建函数中断。
- **影响范围**：仅 UI（client）层；host 端 18 个安全工具与 `/vulnsec/api` 均正常。
- **修复方式**：把 `mkBtn` 定义移动到 `buildWorkbench()` 顶部（紧邻 `ensureStyles()` 之后），与 `el()` 等工具函数同区；`logEntry` 仅在按钮点击回调中延迟使用，无 TDZ 风险，保持不变。
- **验证**：构建产物中 `buildWorkbench` 起始位置 < `mkBtn` 定义位置 < 首个调用点位置；HTTP 端点 `/plugins/dsh-vulnsec-bridge/client.js` 已交付新 bundle。

### 部署无关性改造（同版本内，消除环境/版本影响）

| 改造点 | 旧行为（环境敏感） | 新行为（位置无关） |
|---|---|---|
| venv 定位 | host 端硬编码本机绝对路径（旧版为机器特定路径，换机器/换目录即失效） | 相对推导 `<插件目录>/../sec-tools-venv`（与一键安装脚本同规则），`VULNSEC_VENV` 可覆盖；CLI 定位仍为 env → venv → PATH |
| 审计记录文件 | 跟随硬编码 venv（`DEFAULT_VENV/..`） | 跟随插件真实位置（`<插件真实目录>/../.vulnsec-audits.json`）——已实测：junction 装配下 Node 对 `import.meta.url` 返回 realpath，两种部署方式落位一致 |
| 一键安装脚本 | `scripts/` 不在发布清单，部署后缺失 | `files` 加入 `scripts/`（tgz 含 `scripts/install-cli.js`） |
| 源码来源 | 脚本中 VulnClaw 仓库名为 `Netw0rkNoob/VulnClaw`（与 README 不一致） | 统一为 `Unclecheng-li/VulnClaw` |
| 版本核对 | 无 | `/vulnsec/api/status` 增加 `version` 字段（读插件 package.json） |

- 验证：构建产物无任何本机绝对路径字样；tgz 解压到新目录可正常 import / 语法检查；隔离实例从新位置装配后 web / client bundle / audits 全部 200，审计记录写入新位置。

### 版本升级防崩溃（同版本内，防御式适配层）

| 改造点 | 说明 |
|---|---|
| `apply()` 永不抛错 | 宿主端拆为 `apply()`（try/catch 最后防线）+ `applyInner()`；浏览器端 `apply()` 同样 try/catch——任何初始化异常只降级记录，不向上抛（避免 fiber 失败 / DSH 启动崩溃） |
| 服务能力探测 | `getService()`：`ctx.get` 优先 + 属性回退，`tools` / `subprocess` / `webServer` 缺失时返回 null；`subprocess.spawn` 缺失时换 `unavailableRunner()`（工具可注册、执行返回明确错误） |
| 逐项容错 | 工具注册循环逐个 try/catch（单个失败只跳过该工具）；Web API 路由经 `getService` 获取 + `typeof` 检查 + 注册处 try/catch |
| 升级自检 | 新增 `scripts/selftest.mjs`：mock 三种场景（完整服务 18 工具+路由 / 空 ctx 降级 / 仅 tools）验证 apply 不抛错，`node scripts/selftest.mjs` 一键运行（11/11 通过） |
| 兼容性文档 | README 新增「版本兼容策略」：防御设计说明、升级自检方法、`dsh plugin remove` 回退方案 |

---

## v0.2.0（2026-08-17）——首发

- 集成 VulnClaw（AI 渗透测试 CLI）与 DeepSec（Shield 代码审计 / Spear 授权渗透）为 18 个 dsh 安全工具；
- 图形化「安全工具台」：设置页签 + 侧边栏入口 + 全屏面板；
- 卡片化操作区：VulnClaw（recon/scan/exploit/run/solve）、Shield（L1/L2/L3 一键审计）、Spear（quick/standard/deep）、Scope 白名单、LLM 配置（Provider/Base URL/模型名/API Key + 连通性测试）、插件安全审查（新加载第三方插件自动 Shield 扫描）；
- 一键安装 CLI：自动创建 venv，从 CDN 拉取 VulnClaw/DeepSec 源码并 pip 安装（幂等）；
- 全部控件悬停提示（自绘最高层级 tooltip）、输出脱敏、结果截断、运行中按钮禁用。
