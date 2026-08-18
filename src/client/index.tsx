/**
 * dsh-vulnsec-bridge 安全工具台 UI（React 组件形态）。
 * 入口：
 *   1) 侧边栏底部「安全工具台」动作（sidebar.footer.action）→ 全屏面板
 *   2) 设置页签（settings.section）→ 设置内页
 * 交互设计：卡片化分组、卡片内独立参数（标签化输入 + 说明性下拉）、
 * 一键审计（deepsec_audit_all）、全控件悬停提示、运行中实时反馈、日志自动置顶。
 */
import { useEffect, useRef } from 'react'
import type { SlotsService } from '@deepseek-ai/dsh-client-ui-slots'

type ClientContext = {
  slots: SlotsService
}

export const inject = ['slots']

const API = '/vulnsec/api'

function el(tag: string, cls?: string, text?: string): HTMLElement {
  const e = document.createElement(tag)
  if (cls) e.className = cls
  if (text !== void 0) e.textContent = text
  return e
}

const styles = `
/* ── 字体与基础排版 ── */
.vs-page{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif;font-size:13px;line-height:1.65;padding:18px 20px;max-width:920px;color:var(--theme-text,#dde3ea)}
.vs-page h3{margin:0 0 4px;font-size:16px;font-weight:650;letter-spacing:.2px;color:var(--theme-text,#f0f3f6)}
.vs-sub{font-size:12px;color:var(--theme-text-secondary,#8b95a3);margin:0 0 14px}
/* ── 状态条 ── */
.vs-status{display:flex;gap:8px;margin:10px 0 16px;flex-wrap:wrap}
.vs-badge{padding:4px 12px;border-radius:999px;font-size:11.5px;font-weight:500;border:1px solid var(--theme-border,#3a4250);cursor:pointer;transition:filter .15s;user-select:none;font-family:ui-monospace,'Cascadia Code',Consolas,monospace}
.vs-badge:hover{filter:brightness(1.2)}
.vs-badge.ok{background:rgba(46,204,113,.13);color:#35d07f;border-color:rgba(46,204,113,.35)}
.vs-badge.bad{background:rgba(231,76,60,.13);color:#ef6a5e;border-color:rgba(231,76,60,.35)}
.vs-badge.loading{background:rgba(250,204,21,.1);color:#e8c547;border-color:rgba(250,204,21,.3)}
/* ── 卡片分组 ── */
.vs-card{background:var(--theme-input-bg,#12151a);border:1px solid var(--theme-border,#2b323d);border-radius:10px;padding:12px 14px;margin-bottom:14px}
.vs-card-head{display:flex;align-items:center;gap:8px;margin-bottom:10px}
.vs-card-head .ic{font-size:14px;width:20px;text-align:center;flex:none}
.vs-card-head .tt{font-size:12.5px;font-weight:650;letter-spacing:.3px;color:var(--theme-text,#e6eaef)}
.vs-card-head .tag{margin-left:auto;font-size:10.5px;color:var(--theme-text-secondary,#8b95a3);border:1px solid var(--theme-border,#39414d);border-radius:999px;padding:1px 8px;font-family:ui-monospace,Consolas,monospace;white-space:nowrap}
.vs-hint{font-size:11px;color:var(--theme-text-secondary,#7f8a99);margin:8px 0 0;line-height:1.5}
/* ── 表单 ── */
.vs-field{display:flex;align-items:center;gap:6px;flex:1;min-width:220px}
.vs-field.grow2{flex:2}
.vs-label{font-size:11px;color:var(--theme-text-secondary,#8b95a3);font-family:ui-monospace,'Cascadia Code',Consolas,monospace;white-space:nowrap;flex:none}
.vs-input{flex:1;min-width:120px;background:#0c0e12;color:var(--theme-text,#dde3ea);border:1px solid var(--theme-border,#333b47);border-radius:7px;padding:7px 10px;font-size:12.5px;font-family:inherit;transition:border-color .15s,box-shadow .15s}
.vs-input:focus{outline:none;border-color:var(--theme-accent,#4a9eff);box-shadow:0 0 0 2px rgba(74,158,255,.18)}
.vs-input::placeholder{color:#5b6675}
.vs-select{background:#0c0e12;color:var(--theme-text,#dde3ea);border:1px solid var(--theme-border,#333b47);border-radius:7px;padding:6px 8px;font-size:12px;font-family:inherit;cursor:pointer}
.vs-select:focus{outline:none;border-color:var(--theme-accent,#4a9eff)}
.vs-row{display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap;align-items:center}
/* ── 按钮 ── */
.vs-btn{background:var(--theme-accent,#4a9eff);color:#fff;border:none;border-radius:7px;padding:7px 14px;cursor:pointer;font-size:12.5px;font-weight:550;white-space:nowrap;transition:filter .15s,transform .05s;font-family:inherit}
.vs-btn:hover:not(:disabled){filter:brightness(1.12)}
.vs-btn:active:not(:disabled){transform:translateY(1px)}
.vs-btn.ghost{background:transparent;border:1px solid var(--theme-border,#3d4653);color:var(--theme-text,#c7ced8)}
.vs-btn.ghost:hover:not(:disabled){background:rgba(255,255,255,.05);border-color:#4d5868}
.vs-btn.danger{background:transparent;border:1px solid #b3362d;color:#e06056}
.vs-btn.danger:hover:not(:disabled){background:rgba(231,76,60,.1)}
.vs-btn.gold{background:linear-gradient(135deg,#d9a514,#b8860b);color:#14181d}
.vs-btn.gold:hover:not(:disabled){filter:brightness(1.1)}
.vs-btn:disabled{opacity:.55;cursor:wait}
/* ── 日志 ── */
.vs-log{background:#0a0c0f;border:1px solid var(--theme-border,#262d37);border-radius:10px;padding:10px 12px;margin-top:4px;max-height:380px;overflow:auto;font-family:ui-monospace,'Cascadia Code',Consolas,monospace;font-size:11.5px;line-height:1.6}
.vs-log .entry{margin-bottom:9px;border-bottom:1px dashed #1d232c;padding-bottom:7px}
.vs-log .entry:last-child{border-bottom:none}
.vs-log .head{color:var(--theme-text-secondary,#7f8a99);margin-bottom:2px;font-size:10.5px;letter-spacing:.2px}
.vs-log .head.err{color:#ef6a5e}
.vs-log .body{color:#c9d2dd;word-break:break-all}
/* ── 侧边栏入口（与设置按钮对齐：dsw alias 变量 + 同尺寸/圆角/间距） ── */
.vs-sidebar-entry{box-sizing:border-box;cursor:pointer;width:calc(100% + 8px);height:34px;color:var(--dsw-alias-label-primary,#c7ced8);background:0 0;border:none;border-radius:12px;flex:none;align-items:center;gap:8px;margin:4px -4px;padding:6px 2px 6px 10px;font-family:inherit;font-size:14px;line-height:22px;display:flex;overflow:hidden;text-align:left}
.vs-sidebar-entry:hover{background:var(--dsw-alias-interactive-bg-hover,rgba(255,255,255,.06))}
.vs-sidebar-entry .ic{font-size:15px;line-height:1;flex:none}
.vs-sidebar-entry.rail{border-radius:50%;justify-content:center;gap:0;width:36px;height:36px;margin:8px 0 10px;padding:0}
/* ── 浮层 ── */
.vs-overlay{position:fixed;inset:0;z-index:9999;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;backdrop-filter:blur(3px)}
.vs-overlay-card{background:var(--theme-input-bg,#0e1014);border:1px solid var(--theme-border,#2b323d);border-radius:14px;width:min(1000px,94vw);height:min(88vh,840px);display:flex;flex-direction:column;box-shadow:0 16px 64px rgba(0,0,0,.55)}
.vs-overlay-head{display:flex;align-items:center;justify-content:space-between;padding:12px 18px;border-bottom:1px solid var(--theme-border,#2b323d)}
.vs-overlay-head .t{font-size:14.5px;font-weight:650;color:var(--theme-text,#eef1f5)}
.vs-overlay-head .t .sub{font-size:11px;color:var(--theme-text-secondary,#7f8a99);font-weight:400;margin-left:8px}
.vs-overlay-body{flex:1;overflow:auto}
.vs-close{background:transparent;border:1px solid var(--theme-border,#3d4653);color:var(--theme-text-secondary,#9aa4b2);border-radius:8px;width:30px;height:30px;cursor:pointer;font-size:14px;line-height:1;transition:color .15s,border-color .15s}
.vs-close:hover{color:#ef6a5e;border-color:#b3362d}
.vs-footer{margin-top:12px;padding-top:10px;border-top:1px solid var(--theme-border,#262d37);font-size:11px;color:var(--theme-text-secondary,#7f8a99);display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px}
.vs-kbd{font-family:ui-monospace,Consolas,monospace;background:#1a1f27;border:1px solid #333b47;border-bottom-width:2px;border-radius:4px;padding:0 5px;font-size:10.5px;color:#b9c2cd}
/* ── 保存反馈 ── */
.vs-save-fb{font-size:11.5px;font-weight:500;align-self:center;white-space:nowrap}
.vs-save-fb.busy{color:#e8c547}
.vs-save-fb.ok{color:#35d07f}
.vs-save-fb.err{color:#ef6a5e}
/* ── 自绘悬停提示（原生 title 在边缘会被遮挡，改用最高层级浮层） ── */
.vs-tip{position:fixed;z-index:2147483647;pointer-events:none;display:none;max-width:340px;padding:6px 10px;background:#10131a;border:1px solid #3a4250;border-radius:7px;box-shadow:0 4px 16px rgba(0,0,0,.45);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','Microsoft YaHei',sans-serif;font-size:11.5px;line-height:1.55;color:#d7dee8;white-space:pre-wrap;word-break:break-word}
`

let stylesInjected = false
function ensureStyles(): void {
  if (stylesInjected) return
  stylesInjected = true
  const style = document.createElement('style')
  style.textContent = styles
  document.head.appendChild(style)
  attachGlobalTooltip()
}

/* ── 自绘 tooltip：全局事件委托，读取 [data-tip]，延迟 250ms 显示，跟随鼠标，视口边缘自动翻转 ── */
let tipEl: HTMLElement | null = null
let tipTimer: number | undefined
let tipBound = false

function showTip(text: string, x: number, y: number): void {
  if (!tipEl) {
    tipEl = el('div', 'vs-tip')
    document.body.appendChild(tipEl)
  }
  tipEl.textContent = text
  tipEl.style.display = 'block'
  const pad = 10
  let left = x + 14
  let top = y + 14
  const rect = tipEl.getBoundingClientRect()
  if (left + rect.width > window.innerWidth - pad) left = Math.max(pad, x - rect.width - 10)
  if (top + rect.height > window.innerHeight - pad) top = Math.max(pad, y - rect.height - 10)
  tipEl.style.left = left + 'px'
  tipEl.style.top = top + 'px'
}

function hideTip(): void {
  if (tipTimer !== undefined) { clearTimeout(tipTimer); tipTimer = undefined }
  if (tipEl) tipEl.style.display = 'none'
}

function attachGlobalTooltip(): void {
  if (tipBound) return
  tipBound = true
  document.addEventListener('mouseover', (e) => {
    const t = (e.target as HTMLElement | null)?.closest?.('[data-tip]') as HTMLElement | null
    if (!t) { hideTip(); return }
    const text = t.getAttribute('data-tip') ?? ''
    if (!text) return
    if (tipTimer !== undefined) clearTimeout(tipTimer)
    tipTimer = window.setTimeout(() => showTip(text, e.clientX, e.clientY), 250)
  })
  document.addEventListener('mousemove', (e) => {
    if (tipEl && tipEl.style.display === 'block' && tipEl.textContent) {
      showTip(tipEl.textContent, e.clientX, e.clientY)
    }
  })
  document.addEventListener('mouseout', (e) => {
    const to = e.relatedTarget as HTMLElement | null
    if (!to || !to.closest?.('[data-tip]')) hideTip()
  })
  document.addEventListener('click', hideTip)
  document.addEventListener('scroll', hideTip, true)
}

function fetchJson(path: string, init?: RequestInit): Promise<any> {
  return fetch(API + path, {
    headers: { 'content-type': 'application/json' },
    ...init,
  }).then((r) => r.json())
}

/** 卡片分组头：图标 + 标题 + 右侧小标签。 */
function cardHead(icon: string, title: string, tag?: string): HTMLElement {
  const head = el('div', 'vs-card-head')
  head.append(el('span', 'ic', icon))
  head.append(el('span', 'tt', title))
  if (tag) head.append(el('span', 'tag', tag))
  return head
}

/** 带标签的输入行：label + input。 */
function labeledInput(label: string, placeholder: string, title: string, cls = ''): HTMLInputElement {
  const wrap = el('div', 'vs-field' + (cls ? ' ' + cls : ''))
  wrap.append(el('span', 'vs-label', label))
  const input = el('input', 'vs-input') as HTMLInputElement
  input.placeholder = placeholder
  input.dataset.tip = title
  wrap.append(input)
  return input as HTMLInputElement & { __wrap?: HTMLElement }
}

/** 把输入框包进带标签的 field 容器（返回 field 容器，输入框已挂 label）。 */
function field(label: string, input: HTMLInputElement | HTMLSelectElement, title?: string): HTMLElement {
  const wrap = el('div', 'vs-field')
  wrap.append(el('span', 'vs-label', label))
  if (title) wrap.dataset.tip = title
  wrap.append(input)
  return wrap
}

/** 构建安全工具台页面（settings 页签与侧边栏浮层共用）。 */
function buildWorkbench(): HTMLElement {
  ensureStyles()

  const mkBtn = (label: string, title: string, cls = 'vs-btn ghost'): HTMLButtonElement => {
    const b = el('button', cls, label) as HTMLButtonElement
    b.dataset.tip = title
    b.dataset.label = label
    return b
  }

  const page = el('div', 'vs-page')
  page.append(el('h3', undefined, '安全工具台'))
  page.append(el('p', 'vs-sub', 'VulnClaw × DeepSec · 所有渗透操作仅限你拥有或已书面授权的目标；DeepSec Spear 目标必须在 scope 白名单内。'))

  // ── 状态条 ──
  const status = el('div', 'vs-status')
  const badgeVc = el('span', 'vs-badge', 'vulnclaw: …')
  const badgeDs = el('span', 'vs-badge', 'deepsec: …')
  badgeVc.dataset.tip = '点击重新检测 VulnClaw CLI 可用性'
  badgeDs.dataset.tip = '点击重新检测 DeepSec CLI 可用性'
  status.append(badgeVc, badgeDs)
  page.append(status)

  const refreshStatus = (): void => {
    badgeVc.className = 'vs-badge loading'
    badgeDs.className = 'vs-badge loading'
    badgeVc.textContent = 'vulnclaw: 检测中…'
    badgeDs.textContent = 'deepsec: 检测中…'
    fetchJson('/status').then((d) => {
      badgeVc.textContent = d?.vulnclaw ? `vulnclaw ✓` : 'vulnclaw ✗ 未安装'
      badgeVc.dataset.tip = d?.vulnclaw ? `vulnclaw: ${d.vulnclaw}` : 'vulnclaw 未找到——请安装或设置 VULNSEC_VULNCLAW'
      badgeVc.className = 'vs-badge ' + (d?.vulnclaw ? 'ok' : 'bad')
      badgeDs.textContent = d?.deepsec ? `deepsec ✓` : 'deepsec ✗ 未安装'
      badgeDs.dataset.tip = d?.deepsec ? `deepsec: ${d.deepsec}` : 'deepsec 未找到——请安装或设置 VULNSEC_DEEPSEC'
      badgeDs.className = 'vs-badge ' + (d?.deepsec ? 'ok' : 'bad')
    }).catch(() => {
      badgeVc.textContent = 'vulnclaw: 接口不可用'
      badgeDs.textContent = 'deepsec: 接口不可用'
      badgeVc.className = 'vs-badge bad'
      badgeDs.className = 'vs-badge bad'
    })
  }
  badgeVc.addEventListener('click', refreshStatus)
  badgeDs.addEventListener('click', refreshStatus)
  refreshStatus()

  // ── 一键安装 CLI（无 vulnclaw/deepsec 时使用） ──
  const installBtn = mkBtn('⚡ 一键安装 CLI', '自动创建 venv 并安装 VulnClaw + DeepSec（jsdelivr 拉源码 + pip；幂等，已装则跳过；约需几分钟）', 'vs-btn gold')
  installBtn.addEventListener('click', () => {
    installBtn.disabled = true
    installBtn.textContent = '◌ 安装中…（约几分钟）'
    logEntry('⚡ 一键安装 CLI', '自动创建 venv + 安装 VulnClaw/DeepSec，请稍候…')
    fetchJson('/install', { method: 'POST', body: JSON.stringify({}) })
      .then((d) => {
        const r = d?.result ?? {}
        logEntry('⚡ 一键安装 CLI · exit=' + String(r.exitCode ?? '?'), String(r.output ?? JSON.stringify(d)), !d?.ok || r.exitCode !== 0)
        refreshStatus()
      })
      .catch((e) => logEntry('✗ 一键安装 CLI', String(e), true))
      .finally(() => {
        installBtn.disabled = false
        installBtn.textContent = '⚡ 一键安装 CLI'
      })
  })
  status.append(installBtn)

  // ── 日志区 ──
  const log = el('div', 'vs-log')
  const logEntry = (head: string, body: string, isErr = false): void => {
    const entry = el('div', 'entry')
    const hd = el('div', 'head' + (isErr ? ' err' : ''), head)
    const bd = el('div', 'body', body || '（无输出）')
    entry.append(hd, bd)
    log.prepend(entry)
    while (log.children.length > 40) log.lastChild?.remove()
    log.scrollTop = 0
  }
  page.append(log)

  // 工具执行（target 从调用方传入的输入框取值）
  const runTool = (tool: string, label: string, extra: Record<string, string>, groupBtns: HTMLElement[], targetInput: HTMLInputElement, needTarget = true): void => {
    const payload: Record<string, string> = { tool, target: targetInput.value.trim(), ...extra }
    if (needTarget && !payload.target) {
      logEntry('✗ ' + label, '目标不能为空', true)
      targetInput.focus()
      return
    }
    for (const b of groupBtns) {
      b.disabled = true
      if (b.dataset.label) b.textContent = '◌ 运行中…'
    }
    logEntry(`▶ ${label} ${payload.target || ''}`, '任务已提交，等待输出…')
    fetchJson('/run', { method: 'POST', body: JSON.stringify(payload) })
      .then((d) => {
        const r = d?.result ?? {}
        logEntry(`⏎ ${label} · exit=${r.exitCode ?? 'null'}${r.truncated ? '（输出超长已截断）' : ''}`, String(r.output ?? JSON.stringify(d)), !d?.ok || r.exitCode !== 0)
      })
      .catch((e) => logEntry(`✗ ${label}`, String(e), true))
      .finally(() => {
        for (const b of groupBtns) {
          b.disabled = false
          if (b.dataset.label) b.textContent = b.dataset.label
        }
      })
  }

  // ══════════ VulnClaw 卡片 ══════════
  const vcCard = el('div', 'vs-card')
  vcCard.append(cardHead('🦞', 'VulnClaw — AI 渗透测试', 'recon → exploit'))
  const vcRow = el('div', 'vs-row')
  const vcTarget = el('input', 'vs-input') as HTMLInputElement
  vcTarget.placeholder = 'https://target.example 或 192.168.1.1'
  vcTarget.dataset.tip = '渗透目标主机或 URL（必填）'
  vcRow.append(field('目标', vcTarget))
  page.append(vcCard)
  const vcParamRow = el('div', 'vs-row')
  const vcPorts = el('input', 'vs-input') as HTMLInputElement
  vcPorts.placeholder = '如 80,443,8080'
  vcPorts.dataset.tip = '漏洞扫描的端口范围（可选，留空 = 默认）'
  const vcCve = el('input', 'vs-input') as HTMLInputElement
  vcCve.placeholder = '如 CVE-2024-1234'
  vcCve.dataset.tip = '漏洞利用阶段指定的 CVE（可选，留空 = 自动发现）'
  const vcGoal = el('input', 'vs-input') as HTMLInputElement
  vcGoal.placeholder = '如「拿到 flag」'
  vcGoal.dataset.tip = '目标驱动求解的目标描述（solve 专用，可选）'
  vcParamRow.append(field('端口', vcPorts), field('CVE', vcCve), field('goal', vcGoal))
  vcCard.append(vcRow, vcParamRow)
  const vcBtns = el('div', 'vs-actions')
  const vcBtnRun = mkBtn('⚡ 一键全流程 run', 'VulnClaw 全流程：信息收集 → 漏洞发现 → 利用 → 报告（⚠️ 仅限授权目标，可能运行较久）', 'vs-btn')
  const mkVc = (label: string, tool: string, hint: string, extra: () => Record<string, string>): void => {
    const b = mkBtn(label, hint)
    b.addEventListener('click', () => runTool(tool, label, extra(), [b, vcBtnRun], vcTarget))
    vcBtns.append(b)
  }
  vcBtnRun.addEventListener('click', () => runTool('vulnclaw_run', '全流程 run', {}, [vcBtnRun], vcTarget))
  vcTarget.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') vcBtnRun.click()
  })
  mkVc('信息收集 recon', 'vulnclaw_recon', '仅执行信息收集阶段：指纹识别、端口扫描、目录枚举（⚠️ 仅限授权目标）')
  mkVc('漏洞扫描 scan', 'vulnclaw_scan', '漏洞扫描阶段：检测注入点、已知 CVE、配置缺陷（⚠️ 仅限授权目标）', () => ({ ports: vcPorts.value.trim() }))
  mkVc('漏洞利用 exploit', 'vulnclaw_exploit', '漏洞利用阶段：PoC 验证、权限获取（⚠️ 仅限授权目标）', () => ({ cve: vcCve.value.trim() }))
  mkVc('目标求解 solve', 'vulnclaw_solve', '模型主导的定向求解：拿到目标即停，无固定轮数（⚠️ 仅限授权目标/CTF）', () => ({ goal: vcGoal.value.trim() }))
  vcBtns.prepend(vcBtnRun)
  vcCard.append(vcBtns)
  vcCard.append(el('div', 'vs-hint', '输入目标后回车 = 一键全流程；端口 / CVE / goal 为可选参数，对应 scan / exploit / solve。'))
  page.append(vcCard)

  // ══════════ DeepSec Shield 卡片（含一键审计） ══════════
  const shieldCard = el('div', 'vs-card')
  shieldCard.append(cardHead('🛡', 'DeepSec Shield — 代码安全审计', 'L1 <50ms · L2 <2s · L3 LLM'))
  const shieldRow = el('div', 'vs-row')
  const shieldTarget = el('input', 'vs-input') as HTMLInputElement
  shieldTarget.placeholder = 'D:/projects/app'
  shieldTarget.dataset.tip = '要审计的项目目录或单个文件（node_modules/.git 等自动排除）'
  shieldRow.append(field('路径', shieldTarget))
  const shieldOptRow = el('div', 'vs-row')
  const shieldLayer = el('select', 'vs-select') as HTMLSelectElement
  shieldLayer.dataset.tip = '检测层：L1 启发式（最快）/ L2 Tree-sitter AST / L3 LLM 语义（需配置 LLM Key）/ all 全开'
  for (const [v, t] of [['all', 'all · 全部层'], ['l1', 'l1 · 启发式（最快）'], ['l2', 'l2 · AST 分析'], ['l3', 'l3 · LLM 语义（需 Key）']] as const) {
    const o = document.createElement('option')
    o.value = v
    o.textContent = t
    shieldLayer.append(o)
  }
  const shieldFmt = el('select', 'vs-select') as HTMLSelectElement
  shieldFmt.dataset.tip = '输出格式：text 可读摘要 / json 结构化 / sarif 标准交换 / markdown 报告'
  for (const [v, t] of [['text', 'text · 摘要'], ['json', 'json · 结构化'], ['sarif', 'sarif · 标准'], ['markdown', 'md · 报告']] as const) {
    const o = document.createElement('option')
    o.value = v
    o.textContent = t
    shieldFmt.append(o)
  }
  shieldOptRow.append(field('检测层', shieldLayer), field('格式', shieldFmt))
  shieldCard.append(shieldRow, shieldOptRow)
  const shieldBtns = el('div', 'vs-actions')
  const auditAll = mkBtn('⚡ 一键审计', '对目录依次执行：Shield 全层扫描 → 供应链/幻觉包检查 → Agent 配置审计，合并输出（本地为主，供应链检查需联网）', 'vs-btn gold')
  auditAll.addEventListener('click', () => runTool('deepsec_audit_all', '一键审计', {}, [auditAll], shieldTarget))
  const shieldScan = mkBtn('Shield 扫描', '仅执行代码安全扫描（选定的检测层与格式）', 'vs-btn')
  shieldScan.addEventListener('click', () => runTool('deepsec_shield_scan', 'Shield 扫描', { layer: shieldLayer.value, format: shieldFmt.value }, [shieldScan], shieldTarget))
  const shieldSupply = mkBtn('供应链检查', '校验项目依赖清单，检测 AI 幻觉包（对照 npm/PyPI/Cargo/Go/Maven 注册表，需联网）')
  shieldSupply.addEventListener('click', () => runTool('deepsec_shield_supply_chain', '供应链检查', {}, [shieldSupply], shieldTarget))
  const shieldAgent = mkBtn('Agent 配置审计', '扫描 agent 配置文件（提示词/工具/MCP）中的安全隐患')
  shieldAgent.addEventListener('click', () => runTool('deepsec_shield_agent_audit', 'Agent 配置审计', {}, [shieldAgent], shieldTarget))
  shieldTarget.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') auditAll.click()
  })
  shieldBtns.append(auditAll, shieldScan, shieldSupply, shieldAgent)
  shieldCard.append(shieldBtns)
  shieldCard.append(el('div', 'vs-hint', '「一键审计」= 三条命令合并执行，适合快速摸底；输入路径后回车也可触发。L3 语义层需先配置 LLM Key。'))
  page.append(shieldCard)

  // ══════════ DeepSec Spear 卡片 ══════════
  const spearCard = el('div', 'vs-card')
  spearCard.append(cardHead('🎯', 'DeepSec Spear — 授权渗透', 'scope 白名单闸门'))
  const spearRow = el('div', 'vs-row')
  const spearTarget = el('input', 'vs-input') as HTMLInputElement
  spearTarget.placeholder = 'https://authorized-target.example'
  spearTarget.dataset.tip = '渗透目标 URL（必填，必须在 scope 白名单内）'
  spearRow.append(field('目标', spearTarget))
  const spearOptRow = el('div', 'vs-row')
  const spearAuth = el('input', 'vs-input') as HTMLInputElement
  spearAuth.placeholder = '~/.deepsec/targets/scope.json'
  spearAuth.dataset.tip = 'scope.json 授权白名单路径；目标不在白名单内会被 CLI 直接拒绝'
  spearOptRow.append(field('scope 文件', spearAuth))
  const spearMode = el('select', 'vs-select') as HTMLSelectElement
  spearMode.dataset.tip = '执行模式：quick 快速 / standard 标准 / deep 深度（红队）'
  for (const [v, t] of [['quick', 'quick · 快速'], ['standard', 'standard · 标准'], ['deep', 'deep · 深度']] as const) {
    const o = document.createElement('option')
    o.value = v
    o.textContent = t
    spearMode.append(o)
  }
  spearOptRow.append(field('模式', spearMode))
  spearCard.append(spearRow, spearOptRow)
  const spearBtns = el('div', 'vs-actions')
  const spearRunBtn = mkBtn('⚡ 渗透 spear run', 'Spear 端到端授权渗透：recon → explore → fact → reflect → report → PoC（可能运行较久）', 'vs-btn')
  const spearRecon = mkBtn('侦察 spear recon', 'Spear 侦察阶段：recon → explore → fact → reflect（目标必须在 scope 白名单内）')
  const spearReport = mkBtn('生成报告', '从最近一次 Spear 会话生成 Markdown/JSON/SARIF/HTML 报告')
  spearRunBtn.addEventListener('click', () => runTool('deepsec_spear_run', 'spear run', { authorized: spearAuth.value.trim() || '~/.deepsec/targets/scope.json', mode: spearMode.value }, [spearRunBtn, spearRecon], spearTarget))
  spearRecon.addEventListener('click', () => runTool('deepsec_spear_recon', 'spear recon', { authorized: spearAuth.value.trim() || '~/.deepsec/targets/scope.json', mode: spearMode.value }, [spearRecon, spearRunBtn], spearTarget))
  spearReport.addEventListener('click', () => runTool('deepsec_report', '生成报告', {}, [spearReport], spearTarget, false))
  spearBtns.append(spearRunBtn, spearRecon, spearReport)
  spearCard.append(spearBtns)
  spearCard.append(el('div', 'vs-hint', '先在下方 Scope 白名单加入目标，再执行侦察/渗透；否则 CLI 将拒绝未授权目标。'))
  page.append(spearCard)

  // ══════════ Scope 卡片 ══════════
  const scopeCard = el('div', 'vs-card')
  scopeCard.append(cardHead('📋', 'DeepSec Scope — 授权白名单', '写 ~/.deepsec/targets/scope.json'))
  const scopeRow = el('div', 'vs-row')
  const scopeTarget = el('input', 'vs-input') as HTMLInputElement
  scopeTarget.placeholder = 'https://your-authorized-domain.com'
  scopeTarget.dataset.tip = '要加入白名单的目标 URL；仅添加你拥有或已书面授权的资产'
  scopeRow.append(field('目标', scopeTarget))
  const scopeBtns = el('div', 'vs-actions')
  const scopeAdd = mkBtn('加入白名单', '把目标写入授权白名单（写文件操作）', 'vs-btn')
  const scopeList = mkBtn('列出白名单', '查看当前授权白名单内容')
  const scopeVerify = mkBtn('校验白名单', '校验 scope.json 结构、时间窗口与可选签名')
  scopeAdd.addEventListener('click', () => runTool('deepsec_scope', '加入白名单', { action: 'add' }, [scopeAdd], scopeTarget))
  scopeList.addEventListener('click', () => runTool('deepsec_scope', '列出白名单', { action: 'list' }, [scopeList], scopeTarget, false))
  scopeVerify.addEventListener('click', () => runTool('deepsec_scope', '校验白名单', { action: 'verify' }, [scopeVerify], scopeTarget, false))
  scopeBtns.append(scopeAdd, scopeList, scopeVerify)
  scopeCard.append(scopeRow, scopeBtns)
  page.append(scopeCard)

  // ══════════ 配置卡片（LLM 三要素：Provider / Base URL / 模型名 / API Key） ══════════
  const cfgCard = el('div', 'vs-card')
  cfgCard.append(cardHead('⚙', 'LLM 配置', '三要素 + API Key · 支持自定义端点'))

  // ── 当前 LLM 使用情况（读取两工具实际配置，脱敏展示） ──
  const llmStatusRow = el('div', 'vs-status')
  const llmRefreshBtn = el('button', 'vs-btn ghost', '↻ 刷新') as HTMLButtonElement
  llmRefreshBtn.dataset.tip = '重新读取 VulnClaw / DeepSec 当前 LLM 配置'
  const llmInfoVc = el('span', 'vs-badge', 'VulnClaw LLM: …')
  const llmInfoDs = el('span', 'vs-badge', 'DeepSec LLM: …')
  llmStatusRow.append(llmInfoVc, llmInfoDs, llmRefreshBtn)
  cfgCard.append(llmStatusRow)

  const loadLlmStatus = (): void => {
    llmInfoVc.textContent = 'VulnClaw LLM: 读取中…'
    llmInfoDs.textContent = 'DeepSec LLM: 读取中…'
    fetchJson('/llm')
      .then((d) => {
        if (!d?.ok) {
          llmInfoVc.textContent = 'VulnClaw LLM: 读取失败'
          llmInfoDs.textContent = 'DeepSec LLM: 读取失败'
          return
        }
        const fmt = (kv: Record<string, string>): string =>
          (kv?.provider || '未配置') + ' · ' + (kv?.model || '?') + ' · ' + (kv?.apiKey || '未配置')
        llmInfoVc.textContent = 'VulnClaw LLM: ' + fmt(d.vulnclaw)
        llmInfoVc.title = 'VulnClaw：provider=' + (d.vulnclaw?.provider ?? '?') + ' | base_url=' + (d.vulnclaw?.baseUrl ?? '?') + ' | model=' + (d.vulnclaw?.model ?? '?') + ' | ' + (d.vulnclaw?.apiKey ?? '未配置')
        llmInfoVc.className = 'vs-badge ' + (d.vulnclaw?.apiKey && d.vulnclaw?.apiKey !== '未配置' ? 'ok' : 'bad')
        llmInfoDs.textContent = 'DeepSec LLM: ' + fmt(d.deepsec)
        llmInfoDs.title = 'DeepSec：provider=' + (d.deepsec?.provider ?? '?') + ' | base_url=' + (d.deepsec?.baseUrl ?? '?') + ' | model=' + (d.deepsec?.model ?? '?') + ' | ' + (d.deepsec?.apiKey ?? '未配置')
        llmInfoDs.className = 'vs-badge ' + (d.deepsec?.apiKey && d.deepsec?.apiKey !== '未配置' ? 'ok' : 'bad')
      })
      .catch(() => {
        llmInfoVc.textContent = 'VulnClaw LLM: 接口不可用'
        llmInfoDs.textContent = 'DeepSec LLM: 接口不可用'
      })
  }
  llmRefreshBtn.addEventListener('click', loadLlmStatus)
  loadLlmStatus()

  // ── 连通性测试按钮（随使用情况行） ──
  const llmTestRow = el('div', 'vs-row')
  const llmTestWhich = el('select', 'vs-select') as HTMLSelectElement
  llmTestWhich.dataset.tip = '选择要测试连通性的工具（向其配置的 LLM 端点发一次最小请求）'
  for (const [v, t] of [['vulnclaw', 'VulnClaw'], ['deepsec', 'DeepSec']] as const) {
    const o = document.createElement('option')
    o.value = v
    o.textContent = t
    llmTestWhich.append(o)
  }
  const llmTestBtn = mkBtn('测试 LLM 连通性', '向所选工具配置的 LLM 端点发一次最小请求（ping），验证端点可达 / 密钥有效 / 模型可用', 'vs-btn ghost')
  llmTestBtn.addEventListener('click', () => {
    llmTestBtn.disabled = true
    llmTestBtn.textContent = '◌ 测试中…'
    fetchJson('/llm/test', { method: 'POST', body: JSON.stringify({ which: llmTestWhich.value }) })
      .then((d) => {
        const r = d?.result ?? {}
        const out = String(r.output ?? '').trim()
        const ok = /^HTTP 200|^OK /.test(out)
        logEntry('⚡ LLM 连通性测试 → ' + (llmTestWhich.value === 'deepsec' ? 'DeepSec' : 'VulnClaw'), out || '（无输出）', !ok)
      })
      .catch((e) => logEntry('✗ LLM 连通性测试', String(e), true))
      .finally(() => {
        llmTestBtn.disabled = false
        llmTestBtn.textContent = '测试 LLM 连通性'
      })
  })
  llmTestRow.append(field('测试对象', llmTestWhich), llmTestBtn)
  cfgCard.append(llmTestRow)
  // Provider 预设（选择时自动填充 base_url / model，custom 留空手填）
  const PROVIDER_PRESETS: Record<string, [string, string]> = {
    openai: ['https://api.openai.com/v1', 'gpt-4o'],
    anthropic: ['https://api.anthropic.com/v1', 'claude-sonnet-5'],
    deepseek: ['https://api.deepseek.com', 'deepseek-v4-pro'],
    zhipu: ['https://open.bigmodel.cn/api/paas/v4', 'glm-4.7'],
    moonshot: ['https://api.moonshot.cn/v1', 'kimi-k2.6'],
    qwen: ['https://dashscope.aliyuncs.com/compatible-mode/v1', 'qwen3-max'],
    siliconflow: ['https://api.siliconflow.cn/v1', 'deepseek-ai/DeepSeek-V4-Flash'],
    ollama: ['http://localhost:11434/v1', 'llama3.1'],
  }
  const cfgRow = el('div', 'vs-row')
  const cfgProvider = el('select', 'vs-select') as HTMLSelectElement
  cfgProvider.dataset.tip = '选择 LLM 提供商：预设自动填充 Base URL 与模型名；选 custom 可填任意 OpenAI 兼容端点'
  for (const v of Object.keys(PROVIDER_PRESETS)) {
    const o = document.createElement('option')
    o.value = v
    o.textContent = v
    cfgProvider.append(o)
  }
  const oCustom = document.createElement('option')
  oCustom.value = 'custom'
  oCustom.textContent = 'custom（自定义）'
  cfgProvider.append(oCustom)
  cfgRow.append(field('Provider', cfgProvider))
  // Base URL
  const cfgBase = el('input', 'vs-input') as HTMLInputElement
  cfgBase.placeholder = 'https://your-endpoint/v1'
  cfgBase.dataset.tip = 'LLM API Base URL（OpenAI 兼容端点）；选预设 Provider 自动填充，可修改；custom 时必填'
  const baseField = el('div', 'vs-field')
  baseField.append(el('span', 'vs-label', 'Base URL'))
  baseField.append(cfgBase)
  cfgRow.append(baseField)
  // 模型名
  const cfgModel = el('input', 'vs-input') as HTMLInputElement
  cfgModel.placeholder = '模型名，如 deepseek-chat'
  cfgModel.dataset.tip = '模型名称；选预设 Provider 自动填充，可修改'
  const modelField = el('div', 'vs-field')
  modelField.append(el('span', 'vs-label', '模型名'))
  modelField.append(cfgModel)
  cfgRow.append(modelField)
  // Provider 变化 → 自动填充默认端点/模型
  cfgProvider.addEventListener('change', () => {
    const preset = PROVIDER_PRESETS[cfgProvider.value]
    if (preset) {
      cfgBase.value = preset[0]
      cfgModel.value = preset[1]
    } else {
      cfgBase.value = ''
      cfgModel.value = ''
    }
  })
  // API Key
  const keyRow = el('div', 'vs-row')
  const keyWhich = el('select', 'vs-select') as HTMLSelectElement
  keyWhich.dataset.tip = '配置归属：VulnClaw（~/.vulnclaw/config.yaml）或 DeepSec（~/.deepsec/config.yaml）'
  for (const [v, t] of [['vulnclaw', 'VulnClaw'], ['deepsec', 'DeepSec']] as const) {
    const o = document.createElement('option')
    o.value = v
    o.textContent = t
    keyWhich.append(o)
  }
  keyRow.append(field('Key 归属', keyWhich))
  const cfgKey = el('input', 'vs-input') as HTMLInputElement
  cfgKey.type = 'password'
  cfgKey.placeholder = 'sk-…（仅写本地配置，不回显）'
  cfgKey.dataset.tip = 'LLM API Key：随「保存 LLM 配置」一起写入所选工具的本地配置'
  const keyField = el('div', 'vs-field')
  keyField.append(el('span', 'vs-label', 'API Key'))
  keyField.append(cfgKey)
  keyRow.append(keyField)
  const cfgBtns = el('div', 'vs-actions')
  // 一键保存三要素 + Key（串行写入 provider → base_url → model → api_key）
  const cfgSave = mkBtn('保存 LLM 配置', '依次写入：Provider → Base URL → 模型名 → API Key（仅本地配置，明文不落日志）', 'vs-btn')
  const cfgSaveFb = el('span', 'vs-save-fb', '') as HTMLSpanElement
  cfgSaveFb.dataset.tip = '保存结果实时反馈'
  const setSaveFb = (text: string, kind: 'idle' | 'busy' | 'ok' | 'err'): void => {
    cfgSaveFb.textContent = text
    cfgSaveFb.className = 'vs-save-fb ' + kind
    if (kind === 'idle') cfgSaveFb.textContent = ''
  }
  cfgSave.addEventListener('click', () => {
    const which = keyWhich.value
    const steps: Array<{ action: string; key?: string; value?: string }> = []
    steps.push({ action: 'provider', value: cfgProvider.value })
    if (cfgBase.value.trim()) steps.push({ action: 'set', key: 'llm.base_url', value: cfgBase.value.trim() })
    if (cfgModel.value.trim()) steps.push({ action: 'set', key: 'llm.model', value: cfgModel.value.trim() })
    const key = cfgKey.value.trim()
    if (key) steps.push({ action: 'set', key: 'llm.api_key', value: key })
    if (steps.length === 0) {
      logEntry('✗ 保存 LLM 配置', '没有可保存的内容（Base URL / 模型名 / API Key 至少填一项）', true)
      setSaveFb('无可保存内容', 'err')
      return
    }
    cfgSave.disabled = true
    setSaveFb('保存中…（' + steps.length + ' 步）', 'busy')
    const run = (i: number): void => {
      if (i >= steps.length) {
        logEntry('⚙ LLM 配置已保存 → ' + (which === 'deepsec' ? 'DeepSec' : 'VulnClaw'), 'provider=' + cfgProvider.value + (cfgBase.value.trim() ? ' | base_url=' + cfgBase.value.trim() : '') + (cfgModel.value.trim() ? ' | model=' + cfgModel.value.trim() : '') + (key ? ' | api_key=***' : ''))
        setSaveFb('✓ 已保存', 'ok')
        if (key) cfgKey.value = ''
        cfgSave.disabled = false
        return
      }
      const s = steps[i]
      fetchJson('/config', { method: 'POST', body: JSON.stringify({ which, ...s }) })
        .then((d) => {
          if (!d?.ok) {
            logEntry('✗ 保存失败（第 ' + (i + 1) + ' 步）', String(d?.result?.output ?? JSON.stringify(d)), true)
            setSaveFb('✗ 第 ' + (i + 1) + ' 步失败', 'err')
            cfgSave.disabled = false
            return
          }
          run(i + 1)
        })
        .catch((e) => {
          logEntry('✗ 保存失败（第 ' + (i + 1) + ' 步）', String(e), true)
          setSaveFb('✗ 保存失败', 'err')
          cfgSave.disabled = false
        })
    }
    run(0)
  })
  cfgBtns.append(cfgSave, cfgSaveFb)
  const cfgList = mkBtn('查看配置', '查看 VulnClaw 完整配置（敏感值自动脱敏）')
  cfgList.addEventListener('click', () => runTool('vulnclaw_config', '查看配置', { action: 'list' }, [cfgList], cfgProvider, false))
  cfgBtns.append(cfgSave, cfgList)
  cfgCard.append(cfgRow, keyRow, cfgBtns)
  cfgCard.append(el('div', 'vs-hint', '选预设 Provider 自动填充端点与模型（可改）；选 custom 手填任意 OpenAI 兼容端点。保存 = 依次写入 provider / base_url / model / api_key；Key 仅存本地，界面与日志均不回显明文。'))
  page.append(cfgCard)

  // ══════════ 插件安全审查卡片（新加载第三方插件自动审查 + 手动审查） ══════════
  const auditCard = el('div', 'vs-card')
  auditCard.append(cardHead('🛂', '插件安全审查', '新加载插件自动 Shield 扫描'))
  const auditRow = el('div', 'vs-row')
  const auditName = el('input', 'vs-input') as HTMLInputElement
  auditName.placeholder = '插件包名，如 my-plugin'
  auditName.dataset.tip = '手动审查指定插件（DeepSec Shield L1+L2 扫描其源码目录）；新加载的第三方插件会自动审查'
  auditRow.append(field('插件名', auditName))
  const auditBtn = mkBtn('立即审查', '对该插件源码执行安全扫描（本地离线）', 'vs-btn')
  const auditRefresh = mkBtn('刷新列表', '重新读取审查记录')
  auditRow.append(auditBtn, auditRefresh)
  auditCard.append(auditRow)
  const auditList = el('div', 'vs-log')
  auditList.style.maxHeight = '240px'
  auditCard.append(auditList)
  const renderAudits = (audits: Array<Record<string, unknown>>): void => {
    auditList.textContent = ''
    if (!audits.length) {
      auditList.append(el('div', 'body', '（暂无审查记录——新加载的第三方插件会自动审查并显示在这里）'))
      return
    }
    for (const a of audits) {
      const entry = el('div', 'entry')
      const sev = (a.severity as Record<string, number>) || {}
      const risk = a.status === 'risk'
      const head = el('div', 'head' + (risk ? ' err' : ''), String(a.name) + ' · ' + String(a.at).slice(0, 19) + (risk ? ' ⚠ ' + String(a.findings) + ' 项发现' : ' ✓ 干净'))
      head.dataset.tip = '目录: ' + String(a.dir || '—') + (a.skipped ? '\n说明: ' + String(a.skipped) : '')
      const body = el('div', 'body', (risk ? JSON.stringify(sev) + (a.rules ? '\n' + (a.rules as Array<Record<string, string>>).slice(0, 5).map((r) => ' - [' + r.severity + '] ' + r.id + ' ' + (r.message || '').slice(0, 80)).join('\n') : '') : (a.skipped ? String(a.skipped) : '未发现安全问题')))
      entry.append(head, body)
      auditList.append(entry)
    }
  }
  const loadAudits = (): void => {
    fetchJson('/audits').then((d) => {
      if (d?.ok && Array.isArray(d.audits)) renderAudits(d.audits)
    }).catch(() => { /* 静默 */ })
  }
  auditBtn.addEventListener('click', () => {
    const name = auditName.value.trim()
    if (!name) return logEntry('✗ 插件审查', '插件名不能为空', true)
    auditBtn.disabled = true
    auditBtn.textContent = '◌ 审查中…'
    fetchJson('/audit', { method: 'POST', body: JSON.stringify({ name }) })
      .then((d) => {
        const r = d?.result ?? {}
        logEntry('🛂 插件审查 → ' + name, '状态: ' + String(r.status || '?') + ' | 发现: ' + String(r.findings ?? 0) + ' | ' + String(r.skipped || '已扫描 ' + String(r.dir || '')), r.status === 'risk')
        loadAudits()
      })
      .catch((e) => logEntry('✗ 插件审查', String(e), true))
      .finally(() => {
        auditBtn.disabled = false
        auditBtn.textContent = '立即审查'
      })
  })
  auditRefresh.addEventListener('click', loadAudits)
  auditCard.append(el('div', 'vs-hint', '机制：host 监听插件加载事件（internal/plugin）→ 第三方插件（非官方 @deepseek-ai 包）自动排队执行 Shield L1+L2 扫描（24h 内同插件不重复）→ 记录到插件目录旁的 .vulnsec-audits.json；发现风险会在日志区提示。官方与内置插件自动跳过。'))
  page.append(auditCard)
  loadAudits()

  // ── 页脚 ──
  const footer = el('div', 'vs-footer')
  const kbd = el('span', undefined, '')
  kbd.append(el('span', 'vs-kbd', 'Enter'))
  kbd.append(' 触发本卡片主操作 · ')
  kbd.append(el('span', 'vs-kbd', 'Esc'))
  kbd.append(' 关闭面板 · 悬停任意控件查看说明')
  const clearBtn = mkBtn('清空日志', '清空下方结果日志', 'vs-btn danger')
  clearBtn.addEventListener('click', () => { log.textContent = '' })
  footer.append(kbd, clearBtn)
  page.append(footer)

  return page
}

/** 侧边栏入口 → 全屏面板。 */
function openPanel(): void {
  ensureStyles()
  const overlay = el('div', 'vs-overlay')
  const card = el('div', 'vs-overlay-card')
  const head = el('div', 'vs-overlay-head')
  const title = el('span', 't', '安全工具台')
  title.append(el('span', 'sub', 'VulnClaw × DeepSec'))
  const close = el('button', 'vs-close', '✕') as HTMLButtonElement
  close.dataset.tip = '关闭面板（Esc）'
  head.append(title, close)
  const body = el('div', 'vs-overlay-body')
  body.append(buildWorkbench())
  card.append(head, body)
  overlay.append(card)
  document.body.appendChild(overlay)

  const dismiss = (): void => {
    overlay.remove()
    document.removeEventListener('keydown', onKey)
  }
  const onKey = (e: KeyboardEvent): void => {
    if (e.key === 'Escape') dismiss()
  }
  close.addEventListener('click', dismiss)
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) dismiss()
  })
  document.addEventListener('keydown', onKey)
}

/** 设置页签组件（React 壳 + DOM 内容挂载）。 */
export function WorkbenchSection(): React.JSX.Element {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (ref.current) ref.current.replaceChildren(buildWorkbench())
  }, [])
  return <div ref={ref} />
}

/** 侧边栏底部入口组件（样式与设置按钮对齐：宽列显示文字，rail 模式仅图标圆钮）。 */
export function SidebarEntry(props: { wide?: boolean }): React.JSX.Element {
  ensureStyles()
  const rail = props.wide === false
  return (
    <button type="button" className={'vs-sidebar-entry' + (rail ? ' rail' : '')} onClick={openPanel} data-tip="打开安全工具台：VulnClaw 渗透 / DeepSec 代码审计与授权渗透">
      <span className="ic">⛨</span>
      {!rail && <span>安全工具台</span>}
    </button>
  )
}

export function apply(ctx: ClientContext): void {
  // 版本适配防御：client 服务/slots API 变化时降级（仅 UI 缺失），不抛错影响渲染。
  try {
    // 设置页签入口
    ctx.effect(() => ctx.slots.inject('settings.section', () =>
      ctx.slots.register({
        name: 'settings.section',
        id: 'vulnsec-workbench',
        order: 60,
        label: () => '安全工具台',
      }, WorkbenchSection),
    ))

    // 侧边栏底部入口（设置行旁）
    ctx.effect(() => ctx.slots.inject('sidebar.footer.action', () =>
      ctx.slots.register({
        name: 'sidebar.footer.action',
        id: 'vulnsec-sidebar-entry',
        order: 90,
      }, SidebarEntry),
    ))
  } catch (e) {
    console.warn('[vulnsec-bridge] client 初始化降级: ' + (e instanceof Error ? e.message : String(e)))
  }
}