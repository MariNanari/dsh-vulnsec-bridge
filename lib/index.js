import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
//#region src/index.ts
/**
* dsh-vulnsec-bridge —— 把 VulnClaw（AI 渗透测试 CLI）与 DeepSec（Shield 代码审计 +
* Spear 授权渗透）包装成 dsh 工具。
*
* 设计要点：
* - 纯桥接：通过 DSH 官方 subprocess 服务调用 venv 中的 CLI，本插件零第三方运行时依赖
* - CLI 定位：环境变量 VULNSEC_VULNCLAW / VULNSEC_DEEPSEC > 默认 venv > PATH
* - 输出：合并 stdout/stderr，超长截断，敏感 token 脱敏（sk-…）
* - 授权：VulnClaw/DeepSec 自身带授权闸门（DeepSec scope 白名单），工具描述中声明仅限授权目标
*
* @module dsh-vulnsec-bridge
*/
const inject = [
	"tools",
	"subprocess",
	"webServer"
];
const COLLECT_BYTES = 8388608;
const MAX_RENDER = 12e4;
/**
* 插件根目录（lib/ 的上一级）。所有部署路径均以此相对推导：
*   - venv 默认 <插件目录>/../sec-tools-venv（与 scripts/install-cli.js 完全一致）
*   - 审计记录 <插件目录>/../.vulnsec-audits.json
* 因此插件部署在任意位置（任意盘符/目录）行为一致，
* 不依赖任何机器特定的绝对路径；VULNSEC_VENV 环境变量可整体覆盖 venv 位置。
*/
const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_VENV = path.join(PLUGIN_ROOT, "..", "sec-tools-venv");
/** 插件自身版本（status API 回显，便于确认部署版本）。 */
const PKG_VERSION = (() => {
	try {
		return JSON.parse(fs.readFileSync(path.join(PLUGIN_ROOT, "package.json"), "utf8")).version ?? "0.0.0";
	} catch {
		return "0.0.0";
	}
})();
function createRunner(spawn, defaultTimeoutMs) {
	return { async run(argv, options) {
		const timeoutMs = options?.timeoutMs ?? defaultTimeoutMs;
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(/* @__PURE__ */ new Error("subprocess timed out")), timeoutMs);
		let handle;
		try {
			handle = spawn({
				argv,
				cwd: process.cwd(),
				stdio: {
					stdin: "ignore",
					stdout: { maxBytes: COLLECT_BYTES },
					stderr: { maxBytes: COLLECT_BYTES }
				},
				graceMs: 2e3,
				signal: controller.signal
			});
		} finally {
			clearTimeout(timer);
		}
		const outcome = await handle.done;
		return {
			exitCode: outcome.exitCode,
			signal: outcome.signal,
			stdout: handle.collected.stdout?.readFrom(0).text ?? "",
			stderr: handle.collected.stderr?.readFrom(0).text ?? ""
		};
	} };
}
function resolveCli(name) {
	const envKey = name === "vulnclaw" ? "VULNSEC_VULNCLAW" : "VULNSEC_DEEPSEC";
	const fromEnv = process.env[envKey];
	if (fromEnv && fs.existsSync(fromEnv)) return fromEnv;
	const venvRoot = process.env.VULNSEC_VENV ?? DEFAULT_VENV;
	const binDir = process.platform === "win32" ? "Scripts" : "bin";
	const exe = process.platform === "win32" ? `${name}.exe` : name;
	const venvCli = path.join(venvRoot, binDir, exe);
	if (fs.existsSync(venvCli)) return venvCli;
	const pathDirs = (process.env.PATH ?? "").split(path.delimiter);
	for (const dir of pathDirs) {
		if (!dir) continue;
		const candidate = path.join(dir, exe);
		try {
			if (fs.existsSync(candidate)) return candidate;
		} catch {}
	}
	return null;
}
/** 敏感值脱敏：API key / token / 私钥形态。 */
function redact(text) {
	return text.replace(/\b(sk-[A-Za-z0-9_-]{8,})\b/g, "sk-***").replace(/(api[_-]?key\s*[:=]\s*)[^\s,;]+/gi, "$1***").replace(/(secret\s*[:=]\s*)[^\s,;]+/gi, "$1***").replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)/g, "$1***$2");
}
function missingCliHint(name) {
	return `未找到 ${name} CLI。请安装后重试：\n  venv: ${DEFAULT_VENV}\n  安装: ${DEFAULT_VENV}\\Scripts\\python.exe -m pip install <${name} 源码目录>\n  或设置环境变量 VULNSEC_${name.toUpperCase()} 指向 CLI 可执行文件路径。`;
}
const outputSchema = {
	type: "object",
	properties: {
		label: { type: "string" },
		exitCode: { type: "integer" },
		output: { type: "string" },
		truncated: { type: "boolean" }
	},
	additionalProperties: true
};
function renderToolResult(_args, value) {
	const rec = value ?? {};
	const label = String(rec.label ?? "cli");
	const exit = rec.exitCode === void 0 || rec.exitCode === null ? "null" : String(rec.exitCode);
	let body = String(rec.output ?? "").trim();
	const truncated = rec.truncated === true;
	if (!body) body = "（无输出）";
	else if (truncated) body += "\n…（输出超长已截断）";
	return [{
		type: "text",
		text: `[${label}] exit=${exit}\n${redact(body)}`
	}];
}
function renderStatus(_args, value) {
	return [{
		type: "text",
		text: redact(String((value ?? {}).output ?? "").trim() || "（无输出）")
	}];
}
function buildTool(spec, runner, cliPath) {
	const properties = {};
	const required = [];
	for (const [key, prop] of Object.entries(spec.parameters)) {
		if (prop?.required === true) required.push(key);
		const node = {};
		if (typeof prop?.type === "string") node.type = prop.type;
		if (typeof prop?.description === "string") node.description = prop.description;
		if (prop?.enum !== void 0) node.enum = prop.enum;
		properties[key] = node;
	}
	return {
		name: spec.name,
		description: spec.description,
		parameters: {
			type: "object",
			properties,
			...required.length > 0 ? { required } : {}
		},
		output: {
			schema: outputSchema,
			render: renderToolResult
		},
		async execute(args) {
			if (!cliPath) return {
				label: spec.label,
				exitCode: null,
				output: missingCliHint(spec.label.startsWith("vulnclaw") ? "vulnclaw" : "deepsec"),
				truncated: false
			};
			const argv = [cliPath, ...spec.args(args)];
			const result = await runner.run(argv, { timeoutMs: spec.timeoutMs });
			const body = (result.stdout + (result.stderr ? "\n[stderr]\n" + result.stderr : "")).trim();
			const truncated = body.length > MAX_RENDER;
			return {
				label: spec.label,
				exitCode: result.exitCode,
				output: truncated ? body.slice(0, MAX_RENDER) : body,
				truncated
			};
		},
		timeoutMs: spec.timeoutMs ?? 12e4
	};
}
/**
* cordis 服务安全获取（版本适配层）：ctx.get 优先、属性回退。
* DSH 版本升级后服务名/注入方式可能变化——缺失时返回 null，由调用方降级，
* 而不是直接访问属性抛 TypeError 导致 fiber/启动失败。
*/
function getService(ctx, name) {
	try {
		const g = ctx.get;
		if (typeof g === "function") {
			const v = g.call(ctx, name);
			if (v !== void 0 && v !== null) return v;
		}
	} catch {}
	try {
		const v = ctx[name];
		return v !== void 0 && v !== null ? v : null;
	} catch {
		return null;
	}
}
/** 降级 runner：subprocess 服务缺失时工具仍可注册，执行时返回明确错误而非崩溃。 */
function unavailableRunner(reason) {
	return { async run() {
		return {
			exitCode: null,
			signal: null,
			stdout: "",
			stderr: `subprocess 服务不可用（${reason}）——请升级 dsh-vulnsec-bridge 或检查 DSH 版本兼容性`
		};
	} };
}
function apply(ctx, config) {
	try {
		applyInner(ctx, config);
	} catch (e) {
		try {
			console.warn("[vulnsec-bridge] 初始化降级: " + (e instanceof Error ? e.message : String(e)));
		} catch {}
	}
}
function applyInner(ctx, config) {
	const subprocessSvc = getService(ctx, "subprocess");
	const spawn = subprocessSvc?.spawn;
	const runner = typeof spawn === "function" ? createRunner(spawn.bind(subprocessSvc), 12e4) : unavailableRunner("ctx.subprocess.spawn 缺失（DSH 版本差异）");
	const toolsSvc = getService(ctx, "tools");
	const vulnclawCli = resolveCli("vulnclaw");
	const deepsecCli = resolveCli("deepsec");
	const tools = [
		{
			name: "sec_tools_status",
			description: "检查 VulnClaw 与 DeepSec 两个安全 CLI 是否可用（定位到的可执行文件路径与版本探测）。不联网。",
			parameters: {},
			args: () => [],
			timeoutMs: 6e4,
			label: "status"
		},
		{
			name: "sec_tools_install",
			description: "一键安装 VulnClaw + DeepSec CLI：自动创建独立 venv、从 jsdelivr 拉取源码、pip 安装并验证（幂等，已装则跳过；约需几分钟）。",
			parameters: {},
			args: () => [],
			timeoutMs: 9e5,
			label: "sec-tools install"
		},
		{
			name: "vulnclaw_recon",
			description: "VulnClaw 信息收集阶段：指纹识别、端口扫描、目录枚举等。⚠️ 仅限你已获得书面授权的目标。",
			parameters: { target: {
				type: "string",
				description: "目标主机或 URL，如 target.example.com",
				required: true
			} },
			args: (a) => ["recon", a.target],
			timeoutMs: 3e5,
			label: "vulnclaw recon"
		},
		{
			name: "vulnclaw_scan",
			description: "VulnClaw 漏洞扫描阶段：检测注入点、已知 CVE、配置缺陷。⚠️ 仅限已授权目标。",
			parameters: {
				target: {
					type: "string",
					description: "目标主机或 URL",
					required: true
				},
				ports: {
					type: "string",
					description: "端口列表，如 80,443"
				}
			},
			args: (a) => [
				"scan",
				a.target,
				...a.ports ? ["--ports", a.ports] : []
			],
			timeoutMs: 3e5,
			label: "vulnclaw scan"
		},
		{
			name: "vulnclaw_exploit",
			description: "VulnClaw 漏洞利用阶段：PoC 验证、权限获取。⚠️ 仅限已授权目标。",
			parameters: {
				target: {
					type: "string",
					description: "目标主机或 URL",
					required: true
				},
				cve: {
					type: "string",
					description: "指定 CVE 编号，如 CVE-2024-1234"
				}
			},
			args: (a) => [
				"exploit",
				a.target,
				...a.cve ? ["--cve", a.cve] : []
			],
			timeoutMs: 3e5,
			label: "vulnclaw exploit"
		},
		{
			name: "vulnclaw_run",
			description: "VulnClaw 一键全流程渗透测试（信息收集→漏洞发现→利用→报告，默认 solve 引擎，可能运行较久）。⚠️ 仅限已授权目标。",
			parameters: { target: {
				type: "string",
				description: "目标主机或 URL",
				required: true
			} },
			args: (a) => ["run", a.target],
			timeoutMs: 6e5,
			label: "vulnclaw run"
		},
		{
			name: "vulnclaw_solve",
			description: "VulnClaw 目标驱动求解（模型主导，拿到目标即停，无固定轮数）。⚠️ 仅限已授权目标/CTF。",
			parameters: {
				target: {
					type: "string",
					description: "目标主机或 URL",
					required: true
				},
				goal: {
					type: "string",
					description: "求解目标，如\"拿到 flag\""
				}
			},
			args: (a) => [
				"solve",
				a.target,
				...a.goal ? ["--goal", a.goal] : []
			],
			timeoutMs: 6e5,
			label: "vulnclaw solve"
		},
		{
			name: "vulnclaw_report",
			description: "从 VulnClaw 会话记录生成结构化报告（Markdown + PoC 脚本）。",
			parameters: { session: {
				type: "string",
				description: "会话 JSON 文件路径",
				required: true
			} },
			args: (a) => ["report", a.session],
			timeoutMs: 12e4,
			label: "vulnclaw report"
		},
		{
			name: "vulnclaw_config",
			description: "VulnClaw 配置管理：切换 LLM 提供商 / 读写配置项 / 查看全部配置。含 API Key 等敏感值时输出自动脱敏。",
			parameters: {
				action: {
					type: "string",
					description: "操作：provider 切换提供商 / get 读单项 / set 写配置 / list 列出全部",
					enum: [
						"provider",
						"get",
						"set",
						"list"
					],
					required: true
				},
				provider: {
					type: "string",
					description: "provider 操作时的提供商名，如 deepseek/openai/ollama"
				},
				key: {
					type: "string",
					description: "get/set 时的配置键，如 llm.model"
				},
				value: {
					type: "string",
					description: "set 时的配置值（API Key 也会被脱敏显示）"
				}
			},
			args: (a) => {
				if (a.action === "provider") return [
					"config",
					"provider",
					a.provider ?? ""
				];
				if (a.action === "get") return [
					"config",
					"get",
					a.key ?? ""
				];
				if (a.action === "set") return [
					"config",
					"set",
					a.key ?? "",
					a.value ?? ""
				];
				return ["config", "list"];
			},
			timeoutMs: 6e4,
			label: "vulnclaw config"
		},
		{
			name: "deepsec_shield_scan",
			description: "DeepSec Shield 代码安全审计：L1 启发式（<50ms）/ L2 Tree-sitter AST（<2s）/ L3 LLM 语义分析（需 LLM Key，默认关）。输出 text/json/sarif/markdown/html。",
			parameters: {
				target: {
					type: "string",
					description: "要审计的项目目录或文件",
					required: true
				},
				layer: {
					type: "string",
					description: "检测层：all/l1/l2/l3",
					enum: [
						"all",
						"l1",
						"l2",
						"l3"
					]
				},
				format: {
					type: "string",
					description: "输出格式",
					enum: [
						"text",
						"json",
						"sarif",
						"markdown",
						"html"
					]
				},
				output: {
					type: "string",
					description: "报告输出文件路径（写文件）"
				}
			},
			args: (a) => [
				"shield",
				"scan",
				a.target,
				...a.layer ? ["--layer", a.layer] : [],
				...a.format ? ["--format", a.format] : [],
				...a.output ? ["--output", a.output] : []
			],
			timeoutMs: 3e5,
			label: "deepsec shield scan"
		},
		{
			name: "deepsec_shield_agent_audit",
			description: "DeepSec 配置审计：扫描 agent 配置文件（提示词/工具/MCP 配置）中的安全隐患。",
			parameters: { target: {
				type: "string",
				description: "agent 配置目录",
				required: true
			} },
			args: (a) => [
				"shield",
				"agent-audit",
				a.target
			],
			timeoutMs: 3e5,
			label: "deepsec agent-audit"
		},
		{
			name: "deepsec_shield_supply_chain",
			description: "DeepSec 供应链安全检查：校验项目依赖清单（含幻觉包检测：AI 建议的包名对照 npm/PyPI/Cargo/Go/Maven 注册表）。",
			parameters: {
				target: {
					type: "string",
					description: "项目目录",
					required: true
				},
				privatePackage: {
					type: "string",
					description: "标记为私有的包名（跳过注册表校验）"
				}
			},
			args: (a) => [
				"shield",
				"supply-chain",
				"check",
				a.target,
				...a.privatePackage ? ["--private-package", a.privatePackage] : []
			],
			timeoutMs: 3e5,
			label: "deepsec supply-chain"
		},
		{
			name: "deepsec_spear_recon",
			description: "DeepSec Spear 侦察阶段（recon→explore→fact→reflect 全流程的侦察部分）。目标必须在 scope 白名单内，否则拒绝。⚠️ 仅限已授权目标。",
			parameters: {
				target: {
					type: "string",
					description: "目标 URL，如 https://authorized-target.example",
					required: true
				},
				authorized: {
					type: "string",
					description: "授权范围文件路径（scope.json），必填",
					required: true
				}
			},
			args: (a) => [
				"spear",
				"recon",
				a.target,
				"--authorized",
				a.authorized
			],
			timeoutMs: 6e5,
			label: "deepsec spear recon"
		},
		{
			name: "deepsec_spear_run",
			description: "DeepSec Spear 端到端授权渗透（recon→explore→fact→reflect→report→PoC）。目标必须在 scope 白名单内。⚠️ 仅限已授权目标。",
			parameters: {
				target: {
					type: "string",
					description: "目标 URL",
					required: true
				},
				authorized: {
					type: "string",
					description: "授权范围文件路径（scope.json），必填",
					required: true
				},
				mode: {
					type: "string",
					description: "执行模式",
					enum: [
						"quick",
						"standard",
						"deep"
					]
				}
			},
			args: (a) => [
				"spear",
				"run",
				a.target,
				"--authorized",
				a.authorized,
				...a.mode ? ["--mode", a.mode] : []
			],
			timeoutMs: 9e5,
			label: "deepsec spear run"
		},
		{
			name: "deepsec_scope",
			description: "DeepSec 授权范围管理：list 列出白名单 / add 将目标加入白名单（写 ~/.deepsec/targets/scope.json）/ verify 校验 scope 结构。",
			parameters: {
				action: {
					type: "string",
					description: "操作",
					enum: [
						"list",
						"add",
						"verify"
					],
					required: true
				},
				target: {
					type: "string",
					description: "add 时的目标 URL"
				}
			},
			args: (a) => {
				if (a.action === "list") return ["scope", "list"];
				if (a.action === "verify") return ["scope", "verify"];
				return [
					"scope",
					"add",
					a.target ?? ""
				];
			},
			timeoutMs: 6e4,
			label: "deepsec scope"
		},
		{
			name: "deepsec_config",
			description: "DeepSec 配置管理：init 初始化 / show 查看配置 / set 写配置（如 llm.provider deepseek、llm.api_key）。含敏感值时输出自动脱敏。",
			parameters: {
				action: {
					type: "string",
					description: "操作",
					enum: [
						"init",
						"show",
						"set"
					],
					required: true
				},
				key: {
					type: "string",
					description: "set 时的配置键，如 llm.provider"
				},
				value: {
					type: "string",
					description: "set 时的配置值"
				}
			},
			args: (a) => {
				if (a.action === "init") return ["config", "init"];
				if (a.action === "show") return ["config", "show"];
				return [
					"config",
					"set",
					a.key ?? "",
					a.value ?? ""
				];
			},
			timeoutMs: 6e4,
			label: "deepsec config"
		},
		{
			name: "deepsec_report",
			description: "DeepSec 报告生成：从扫描/渗透结果生成 Markdown/JSON/SARIF/HTML 报告。",
			parameters: {
				target: {
					type: "string",
					description: "报告数据源（会话/结果文件）"
				},
				format: {
					type: "string",
					description: "输出格式",
					enum: [
						"markdown",
						"json",
						"sarif",
						"html"
					]
				}
			},
			args: (a) => [
				"report",
				a.target ?? "",
				...a.format ? ["--format", a.format] : []
			],
			timeoutMs: 12e4,
			label: "deepsec report"
		},
		{
			name: "deepsec_audit_all",
			description: "DeepSec 一键代码审计：对目录依次执行 Shield 全层扫描（L1+L2，L3 视配置）→ 供应链/幻觉包检查 → Agent 配置审计，合并输出。",
			parameters: { target: {
				type: "string",
				description: "要审计的项目目录",
				required: true
			} },
			args: () => [],
			timeoutMs: 9e5,
			label: "deepsec audit-all"
		}
	];
	const definitions = tools.map((spec) => {
		if (spec.name === "sec_tools_status") return {
			name: "sec_tools_status",
			description: "检查 VulnClaw 与 DeepSec 两个安全 CLI 是否可用（定位到的可执行文件路径与版本探测）。不联网。",
			parameters: {
				type: "object",
				properties: {}
			},
			output: {
				schema: outputSchema,
				render: renderStatus
			},
			async execute() {
				return {
					label: "status",
					exitCode: 0,
					output: await statusLines(),
					truncated: false
				};
			},
			timeoutMs: 6e4
		};
		if (spec.name === "sec_tools_install") return {
			name: "sec_tools_install",
			description: spec.description,
			parameters: {
				type: "object",
				properties: {}
			},
			output: {
				schema: outputSchema,
				render: renderToolResult
			},
			async execute() {
				const script = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "scripts", "install-cli.js");
				if (!fs.existsSync(script)) return {
					label: "install",
					exitCode: null,
					output: "安装脚本缺失: " + script + "\n（发行包应包含 scripts/install-cli.js）",
					truncated: false
				};
				const r = await runner.run([
					process.execPath,
					"--use-system-ca",
					script
				], { timeoutMs: 9e5 });
				const body = (r.stdout + (r.stderr ? "\n[stderr]\n" + r.stderr : "")).trim();
				return {
					label: "install",
					exitCode: r.exitCode,
					output: body.slice(0, MAX_RENDER),
					truncated: body.length > MAX_RENDER
				};
			},
			timeoutMs: 9e5
		};
		if (spec.name === "deepsec_audit_all") return {
			name: "deepsec_audit_all",
			description: spec.description,
			parameters: {
				type: "object",
				properties: { target: {
					type: "string",
					description: "要审计的项目目录"
				} },
				required: ["target"]
			},
			output: {
				schema: outputSchema,
				render: renderToolResult
			},
			async execute(args) {
				return runAuditAll(String(args?.target ?? ""));
			},
			timeoutMs: 9e5
		};
		if (spec.name === "deepsec_scope") return {
			name: "deepsec_scope",
			description: spec.description,
			parameters: {
				type: "object",
				properties: {
					action: {
						type: "string",
						enum: [
							"list",
							"add",
							"verify"
						]
					},
					target: { type: "string" }
				},
				required: ["action"]
			},
			output: {
				schema: outputSchema,
				render: renderToolResult
			},
			async execute(args) {
				return runScope(String(args?.action ?? ""), args?.target);
			},
			timeoutMs: 6e4
		};
		return buildTool(spec, runner, spec.label.startsWith("vulnclaw") ? vulnclawCli : deepsecCli);
	});
	async function statusLines() {
		const lines = ["[sec-tools status]"];
		const describe = (name, cli) => {
			if (!cli) return `${name}: 未找到（请先安装或设置 VULNSEC_${name.toUpperCase()}）`;
			return `${name}: ${cli}`;
		};
		lines.push(describe("vulnclaw", vulnclawCli));
		lines.push(describe("deepsec", deepsecCli));
		if (vulnclawCli) {
			const v = await runner.run([vulnclawCli, "--version"], { timeoutMs: 3e4 });
			lines.push("vulnclaw --version: " + (v.stdout.trim() || v.stderr.trim() || `exit=${v.exitCode}`));
		}
		if (deepsecCli) {
			const d = await runner.run([deepsecCli, "--help"], { timeoutMs: 3e4 });
			lines.push("deepsec --help: exit=" + String(d.exitCode) + (d.stdout.includes("shield") ? "（shield/spear 可用）" : ""));
		}
		return lines.join("\n");
	}
	/** 一键审计：串行执行 Shield 全层扫描 → 供应链检查 → Agent 配置审计，合并输出。 */
	async function runAuditAll(target) {
		const label = "deepsec audit-all";
		if (!deepsecCli) return {
			label,
			exitCode: null,
			output: missingCliHint("deepsec"),
			truncated: false
		};
		const trimmed = String(target ?? "").trim();
		if (!trimmed) return {
			label,
			exitCode: null,
			output: "审计路径不能为空",
			truncated: false
		};
		const steps = [
			{
				title: "Shield 扫描（L1+L2，L3 视配置）",
				argv: [
					"shield",
					"scan",
					trimmed,
					"--layer",
					"all",
					"--format",
					"text"
				]
			},
			{
				title: "供应链 / 幻觉包检查",
				argv: [
					"shield",
					"supply-chain",
					"check",
					trimmed
				]
			},
			{
				title: "Agent 配置审计",
				argv: [
					"shield",
					"agent-audit",
					trimmed
				]
			}
		];
		const parts = [];
		let failed = false;
		for (const step of steps) {
			parts.push(`========== ${step.title} ==========`);
			const r = await runner.run([deepsecCli, ...step.argv], { timeoutMs: 3e5 });
			const body = (r.stdout + (r.stderr ? "\n[stderr]\n" + r.stderr : "")).trim();
			parts.push(body || `（无输出，exit=${r.exitCode}）`);
			if (r.exitCode !== 0 && r.exitCode !== null) failed = true;
		}
		const text = parts.join("\n\n");
		return {
			label,
			exitCode: failed ? 1 : 0,
			output: text.slice(0, MAX_RENDER),
			truncated: text.length > MAX_RENDER
		};
	}
	/** DeepSec Scope：list/add 直接读写 ~/.deepsec/targets/scope.json（CLI 无此子命令），verify 走 CLI。 */
	async function runScope(action, target) {
		const label = "deepsec scope";
		const scopeFile = path.join(os.homedir(), ".deepsec", "targets", "scope.json");
		if (action === "list") try {
			const raw = fs.readFileSync(scopeFile, "utf8");
			const j = JSON.parse(raw);
			const targets = Array.isArray(j.targets) ? j.targets.map(String) : [];
			return {
				label,
				exitCode: 0,
				output: "授权白名单（" + scopeFile + "）：\n" + (targets.length > 0 ? targets.map((t) => "- " + t).join("\n") : "（当前为空——先用「加入白名单」添加目标）"),
				truncated: false
			};
		} catch {
			return {
				label,
				exitCode: 0,
				output: "白名单文件不存在或不可读：" + scopeFile + "\n（可先执行「加入白名单」创建）",
				truncated: false
			};
		}
		if (action === "add") {
			const t = String(target ?? "").trim();
			if (!t) return {
				label,
				exitCode: 1,
				output: "目标不能为空",
				truncated: false
			};
			try {
				let j = {
					version: 1,
					targets: []
				};
				try {
					j = JSON.parse(fs.readFileSync(scopeFile, "utf8"));
				} catch {}
				if (!Array.isArray(j.targets)) j.targets = [];
				const norm = t.replace(/\/+$/, "").toLowerCase();
				if (!j.targets.includes(norm)) j.targets.push(norm);
				fs.mkdirSync(path.dirname(scopeFile), { recursive: true });
				fs.writeFileSync(scopeFile, JSON.stringify(j, null, 2) + "\n", "utf8");
				return {
					label,
					exitCode: 0,
					output: "已加入白名单：" + norm + "\n文件：" + scopeFile,
					truncated: false
				};
			} catch (e) {
				return {
					label,
					exitCode: 1,
					output: "写入白名单失败: " + String(e),
					truncated: false
				};
			}
		}
		if (!deepsecCli) return {
			label,
			exitCode: null,
			output: missingCliHint("deepsec"),
			truncated: false
		};
		const r = await runner.run([
			deepsecCli,
			"scope",
			"verify",
			...target ? [target] : []
		], { timeoutMs: 6e4 });
		const body = (r.stdout + (r.stderr ? "\n[stderr]\n" + r.stderr : "")).trim();
		return {
			label,
			exitCode: r.exitCode,
			output: body.slice(0, MAX_RENDER),
			truncated: body.length > MAX_RENDER
		};
	}
	/** 读取 yaml 配置的 llm 段（轻量 kv 解析，不引入 yaml 依赖）。 */
	function readLlmKv(file) {
		const out = {};
		try {
			const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
			let inLlm = false;
			for (const line of text.split("\n")) {
				const trimmed = line.trim();
				if (!trimmed || trimmed.startsWith("#")) continue;
				if (!inLlm) {
					if (trimmed === "llm:") inLlm = true;
					continue;
				}
				if (!/^\s/.test(line)) break;
				const m = /^\s{2}([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/.exec(line);
				if (!m) continue;
				out[m[1]] = m[2].trim().replace(/^['"]|['"]$/g, "");
			}
		} catch {}
		return out;
	}
	/** 两个安全工具的 LLM 使用情况（脱敏）。 */
	function llmStatus() {
		const fmt = (kv) => ({
			provider: kv.provider || "未配置",
			baseUrl: kv.base_url || "未配置",
			model: kv.model || "未配置",
			authMode: kv.auth_mode || (kv.api_key ? "static" : "未配置"),
			apiKey: kv.api_key ? `已配置(${kv.api_key.length}位, ${kv.api_key.slice(0, 6)}...)` : "未配置"
		});
		const vc = readLlmKv(path.join(os.homedir(), ".vulnclaw", "config.yaml"));
		const ds = readLlmKv(path.join(os.homedir(), ".deepsec", "config.yaml"));
		return {
			vulnclaw: fmt(vc),
			deepsec: fmt(ds)
		};
	}
	/** LLM 连通性实测：venv python 读取各自配置发最小请求（key 不经过命令行）。 */
	async function testLlm(which) {
		const label = "llm test (" + which + ")";
		const py = process.platform === "win32" ? path.join(DEFAULT_VENV, "Scripts", "python.exe") : path.join(DEFAULT_VENV, "bin", "python");
		if (!fs.existsSync(py)) return {
			label,
			exitCode: null,
			output: "未找到 venv python: " + py,
			truncated: false
		};
		const code = [
			"import httpx,yaml,sys",
			"from pathlib import Path",
			`cfg = yaml.safe_load((Path.home() / '${which === "deepsec" ? ".deepsec" : ".vulnclaw"}' / 'config.yaml').read_text(encoding='utf-8'))`,
			"llm = cfg.get('llm', {})",
			"url = str(llm.get('base_url', '')).rstrip('/') + '/chat/completions'",
			"try:",
			"    r = httpx.post(url, headers={'Authorization': 'Bearer ' + str(llm.get('api_key', ''))}, json={'model': str(llm.get('model', '')), 'messages': [{'role': 'user', 'content': 'ping'}], 'max_tokens': 8}, timeout=30)",
			"    print('HTTP', r.status_code)",
			"    if r.status_code == 200:",
			"        print('OK', r.json().get('model', ''))",
			"    else:",
			"        print(r.text[:300])",
			"except Exception as e:",
			"    print('ERR', type(e).__name__, str(e)[:200])"
		].join("\n");
		const r = await runner.run([
			py,
			"-c",
			code
		], { timeoutMs: 6e4 });
		const body = (r.stdout + (r.stderr ? "\n[stderr]\n" + r.stderr : "")).trim();
		return {
			label,
			exitCode: r.exitCode,
			output: body.slice(0, 1e3),
			truncated: body.length > 1e3
		};
	}
	const auditFile = path.join(PLUGIN_ROOT, "..", ".vulnsec-audits.json");
	let auditRecords = [];
	try {
		auditRecords = JSON.parse(fs.readFileSync(auditFile, "utf8"));
	} catch {
		auditRecords = [];
	}
	const auditQueue = [];
	/** 第三方插件判定：跳过官方 @deepseek-ai 包、内置 cordis 与自身。 */
	function isThirdParty(entryName) {
		if (!entryName) return false;
		if (entryName.startsWith("@deepseek-ai/")) return false;
		if (entryName.startsWith("cordis") || entryName === "include" || entryName === "group") return false;
		if (entryName === "dsh-vulnsec-bridge" || entryName === "dsh-super-injector") return false;
		return true;
	}
	/** 解析插件包目录（profile node_modules）。 */
	function resolvePluginDir(entryName) {
		const parts = entryName.startsWith("@") ? entryName.split("/") : [entryName];
		const candidates = [path.join(process.env.DSH_HOME || path.join(os.homedir(), ".dsh"), "profiles", "web", "node_modules", ...parts)];
		for (const c of candidates) try {
			if (fs.statSync(c).isDirectory()) return fs.realpathSync(c);
		} catch {}
		return null;
	}
	/** 对插件目录执行 Shield L1+L2 扫描并记录。force=true 时忽略 24h 去重缓存（手动审查）。 */
	async function auditPlugin(entryName, force = false) {
		const existed = auditRecords.find((r) => r.name === entryName);
		if (!force && existed && Date.now() - new Date(existed.at).getTime() < 864e5) return existed;
		const record = {
			name: entryName,
			at: (/* @__PURE__ */ new Date()).toISOString(),
			dir: "",
			findings: 0,
			severity: {},
			rules: [],
			status: "error"
		};
		if (!isThirdParty(entryName)) {
			record.status = "clean";
			record.skipped = "官方/内置插件，跳过";
		} else if (!deepsecCli) record.skipped = "deepsec CLI 不可用";
		else {
			const dir = resolvePluginDir(entryName);
			if (!dir) record.skipped = "未解析到插件目录";
			else {
				record.dir = dir;
				try {
					const reportFile = path.join(path.dirname(auditFile), "audit-" + Date.now() + "-" + Math.floor(Math.random() * 1e4) + ".json");
					const r = await runner.run([
						deepsecCli,
						"shield",
						"scan",
						dir,
						"--layer",
						"l1",
						"--format",
						"json",
						"--output",
						reportFile
					], { timeoutMs: 18e4 });
					let parsed = null;
					try {
						if (fs.existsSync(reportFile)) parsed = JSON.parse(fs.readFileSync(reportFile, "utf8"));
					} catch {}
					if (!parsed) {
						const m = (r.stdout || "").trim().match(/\{[\s\S]*\}/);
						if (m) parsed = JSON.parse(m[0]);
					}
					try {
						fs.rmSync(reportFile, { force: true });
					} catch {}
					if (parsed) {
						const native = Array.isArray(parsed.findings) ? parsed.findings : [];
						const sarif = parsed.runs?.[0]?.results ?? [];
						const results = native.length > 0 ? native : sarif;
						record.findings = results.length;
						for (const res of results) {
							const sev = String(res.severity ?? res.level ?? res.type ?? "warning");
							record.severity[sev] = (record.severity[sev] ?? 0) + 1;
							record.rules.push({
								id: String(res.ruleId ?? res.type ?? "?"),
								severity: sev,
								message: String(res.title ?? res.message?.text ?? "").slice(0, 160)
							});
						}
						record.status = record.findings > 0 ? "risk" : "clean";
					} else record.skipped = "扫描输出解析失败（exit=" + String(r.exitCode) + "）";
				} catch (e) {
					record.skipped = "扫描失败: " + String(e instanceof Error ? e.message : e).slice(0, 120);
				}
			}
		}
		auditRecords = auditRecords.filter((x) => x.name !== entryName);
		auditRecords.unshift(record);
		auditRecords = auditRecords.slice(0, 50);
		try {
			fs.mkdirSync(path.dirname(auditFile), { recursive: true });
			fs.writeFileSync(auditFile, JSON.stringify(auditRecords, null, 2), "utf8");
		} catch {}
		return record;
	}
	/** 排队执行审查（事件触发时异步、不阻塞加载）。 */
	function queueAudit(entryName) {
		const task = (async () => {
			try {
				const rec = await auditPlugin(entryName);
				if (rec.status === "risk" && typeof ctx.logger?.warn === "function") ctx.logger.warn(`[vulnsec] 插件安全审查发现风险: ${entryName}（${rec.findings} 项）`);
			} catch {}
		})();
		auditQueue.push(task);
		if (auditQueue.length > 20) auditQueue.shift();
	}
	/** 监听插件加载：新 fiber 创建即自动审查（第三方插件）。 */
	if (typeof ctx.on === "function") ctx.on("internal/plugin", (fiber) => {
		try {
			const entryName = fiber?.entry?.options?.name;
			if (entryName && isThirdParty(entryName)) queueAudit(entryName);
		} catch {}
	});
	async function runTool(tool, args) {
		if (tool === "deepsec_audit_all") return runAuditAll(String(args?.target ?? ""));
		if (tool === "sec_tools_status") return {
			label: "status",
			exitCode: 0,
			output: await statusLines(),
			truncated: false
		};
		if (tool === "deepsec_scope") return runScope(String(args?.action ?? ""), args?.target);
		const spec = tools.find((t) => t.name === tool);
		if (!spec) return {
			label: tool,
			exitCode: null,
			output: `未知工具: ${tool}（可用: ${tools.map((t) => t.name).join(", ")}）`,
			truncated: false
		};
		const cliPath = spec.label.startsWith("vulnclaw") ? vulnclawCli : deepsecCli;
		if (!cliPath) return {
			label: spec.label,
			exitCode: null,
			output: missingCliHint(spec.label.startsWith("vulnclaw") ? "vulnclaw" : "deepsec"),
			truncated: false
		};
		const argv = [cliPath, ...spec.args(args)];
		const result = await runner.run(argv, { timeoutMs: spec.timeoutMs });
		const body = (result.stdout + (result.stderr ? "\n[stderr]\n" + result.stderr : "")).trim();
		const truncated = body.length > MAX_RENDER;
		return {
			label: spec.label,
			exitCode: result.exitCode,
			output: truncated ? body.slice(0, MAX_RENDER) : body,
			truncated
		};
	}
	const disposers = [];
	for (const definition of definitions) try {
		if (!toolsSvc || typeof toolsSvc.register !== "function") break;
		disposers.push(toolsSvc.register(definition, { prepend: true }));
	} catch (e) {
		try {
			console.warn("[vulnsec-bridge] 工具注册失败，已跳过: " + definition.name + " — " + (e instanceof Error ? e.message : String(e)));
		} catch {}
	}
	const ws = getService(ctx, "webServer");
	if (ws && typeof ws.register === "function" && typeof ctx.effect === "function") ctx.effect(() => {
		const readBody = (req) => new Promise((resolve) => {
			const chunks = [];
			let settled = false;
			const done = () => {
				if (settled) return;
				settled = true;
				try {
					resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
				} catch {
					resolve({});
				}
			};
			try {
				const stream = req;
				if (typeof stream.on === "function") {
					stream.on("data", (c) => chunks.push(c));
					stream.on("end", done);
				}
			} catch {}
			setTimeout(done, 1e4);
		});
		const send = (res, code, obj) => {
			res.writeHead(code, { "content-type": "application/json; charset=utf-8" });
			res.end(JSON.stringify(obj));
		};
		return ws.register({
			kind: "prefix",
			path: "/vulnsec/api",
			handler: async (req, res) => {
				try {
					const pathname = new URL(req.url ?? "/", "http://localhost").pathname.replace(/^\/vulnsec\/api/, "") || "/";
					if (req.method === "GET" && pathname === "/status") return send(res, 200, {
						ok: true,
						version: PKG_VERSION,
						vulnclaw: vulnclawCli,
						deepsec: deepsecCli,
						status: await statusLines()
					});
					if (req.method === "GET" && pathname === "/llm") return send(res, 200, {
						ok: true,
						...llmStatus()
					});
					if (req.method === "POST" && pathname === "/llm/test") {
						const body = await readBody(req);
						const which = String(body.which ?? "vulnclaw").trim();
						return send(res, 200, {
							ok: true,
							result: await testLlm(which)
						});
					}
					if (req.method === "GET" && pathname === "/audits") return send(res, 200, {
						ok: true,
						audits: auditRecords
					});
					if (req.method === "POST" && pathname === "/audit") {
						const body = await readBody(req);
						const name = String(body.name ?? "").trim();
						if (!name) return send(res, 400, {
							ok: false,
							error: "name 必填"
						});
						const record = await auditPlugin(name, true);
						return send(res, 200, {
							ok: true,
							result: record
						});
					}
					if (req.method === "POST" && pathname === "/install") {
						const script = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "scripts", "install-cli.js");
						if (!fs.existsSync(script)) return send(res, 500, {
							ok: false,
							error: "安装脚本缺失: " + script
						});
						const r = await runner.run([
							process.execPath,
							"--use-system-ca",
							script
						], { timeoutMs: 9e5 });
						const body = (r.stdout + (r.stderr ? "\n[stderr]\n" + r.stderr : "")).trim();
						return send(res, 200, {
							ok: true,
							result: {
								label: "install",
								exitCode: r.exitCode,
								output: body.slice(0, MAX_RENDER),
								truncated: body.length > MAX_RENDER
							}
						});
					}
					if (req.method === "POST" && pathname === "/run") {
						const body = await readBody(req);
						const tool = String(body.tool ?? "").trim();
						if (!tool) return send(res, 400, {
							ok: false,
							error: "tool 必填"
						});
						const args = {};
						for (const key of [
							"target",
							"ports",
							"cve",
							"goal",
							"session",
							"authorized",
							"scope",
							"mode",
							"layer",
							"format",
							"output",
							"action",
							"provider",
							"key",
							"value",
							"privatePackage"
						]) {
							const v = body[key];
							if (v !== void 0 && v !== null) args[key] = String(v);
						}
						return send(res, 200, {
							ok: true,
							result: await runTool(tool, args)
						});
					}
					if (req.method === "POST" && pathname === "/scope") {
						const body = await readBody(req);
						const action = String(body.action ?? "").trim();
						const target = String(body.target ?? "").trim();
						const args = { action };
						if (target) args.target = target;
						return send(res, 200, {
							ok: true,
							result: await runTool("deepsec_scope", args)
						});
					}
					if (req.method === "POST" && pathname === "/config") {
						const body = await readBody(req);
						const which = String(body.which ?? "").trim();
						const action = String(body.action ?? "").trim();
						const args = { action };
						if (body.provider) args.provider = String(body.provider);
						else if (action === "provider" && body.value) args.provider = String(body.value);
						if (body.key) args.key = String(body.key);
						if (body.value) args.value = String(body.value);
						return send(res, 200, {
							ok: true,
							result: await runTool(which === "deepsec" ? "deepsec_config" : "vulnclaw_config", args)
						});
					}
					return send(res, 404, {
						ok: false,
						error: "not found: " + pathname
					});
				} catch (e) {
					return send(res, 500, {
						ok: false,
						error: String(e instanceof Error ? e.message : e)
					});
				}
			}
		});
	}, "vulnsec-bridge: web-api");
	if (typeof ctx.on === "function") ctx.on("dispose", () => {
		for (const dispose of disposers) dispose();
	});
}
//#endregion
export { apply, inject };

//# sourceMappingURL=index.js.map