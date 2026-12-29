---
name: finding-verification
description: Independently verify a reported finding before it counts as confirmed — a different session than the reporter re-runs control/probe pairs and applies per-class proof definitions (banner, reflection, HTTP 200, or a single slow response are not proof). Use when retesting a finding, judging whether evidence actually proves a vulnerability, or deciding reproduced/fixed/inconclusive.
---

# Finding Verification（独立复核）

> 设计来源：Xalgorix (Apache-2.0) 的确定性 control/probe 验证与 proof 定义、OpenHack (AGPL-3.0) 的独立复现三态判定，蒸馏改写。仅用于已授权目标/自有环境。

上报不等于确认。上报者有确认偏误：他构造了 payload，也最容易把巧合读成成功。复核的价值全部来自独立性——**复核者不能是上报者本人会话**，不能沿用上报者的结论当输入，只能把原证据当待证命题重新打一遍。

在 ARTEX 里：手动复核走漏洞详情的复测（retester 独立会话）；开启 `finding_auto_verify` 后每条新 finding 自动启动复核。复核结论出来前，finding 一律标注「未复核」，不得当已确认计数。

## 确定性 verify_* 工具（信号 → 确认 → 上报）

五类漏洞有确定性确认工具，worker 在**先有信号**（报错、反射、可疑入口）后调用，顺序固定：

1. 信号出现 → 调对应 `verify_*`（`verify_sqli` / `verify_ssti` / `verify_path_traversal` / `verify_xxe` / `verify_authbypass`），传入口 url+param、登录态 headers/cookies。
2. verdict=confirmed → 才 `report_finding`，evidence 引用工具的请求序列与标记，流量用 `traffic_search` + `bind_finding_traffic` 绑定。
3. verdict=not_confirmed → `record_fact` 记否定结论，不上报；换入口/换方法须有新信号。
4. verdict=inconclusive → 先排除环境问题（可达性、登录态、baseline 本身异常），不要按 confirmed 上报。

工具是标记级证明（baseline/control/probe 对照、每工具 ≤6 请求、走记录代理），不是扫描器：不要拿它枚举入口或参数。csrf/xss/oob/timing 没有确定性工具，按下面的人工复核流程走。

## 分工

- `whitebox-exploit-*`：上报者如何证明（proof level、上报门槛）。
- `evidence-hygiene`：证据怎么保存、脱敏、绑定流量。
- `triage-validation`：上报前分诊，值不值得报。
- 本 skill：上报后由独立一方复核，判定 reproduced / fixed / inconclusive。

## 复核流程

1. **先读命题，不读结论**：从 `get_finding_retest_context` 拿原证据快照，提取可证伪的命题——哪个入口、什么 payload、声称观察到什么。原 summary 只当线索。
2. **control/probe 成对**：每个 probe 必须配一个 control——同入口、同参数、只去掉攻击成分。proof 是两者差异，不是 probe 单独的响应。
   - control 正常、probe 出现声称效应 → 支持命题。
   - control 与 probe 无差异 → 命题不成立或效应与攻击无关。
   - 两者都异常 → 环境问题，先修环境再判。
3. **换一个变量重打**：至少改一个维度复现（换 payload 等价形式、换测试账号、换时间点），排除缓存、竞态巧合、一次性状态。
4. **最小证明**：只打到证明成立为止。读到一行数据就停，不拖库；拿到执行回显就停，不横向。复核不是二次利用。
5. **记录全过程**：`record_finding_retest_result` 的 evidence 写实际步骤、control/probe 对照、观察、判定依据。失败尝试同样记录——「打了什么、为什么没成立」是 inconclusive 与 fixed 的分界。

## 什么算 proof，什么不算

不算 proof（常见误报源）：

- 版本 banner / 指纹命中已知 CVE——只说明可能受影响，不说明可利用。
- payload 被反射在响应里——反射不等于执行，XSS 要看上下文与实际触发。
- HTTP 200 / 响应变长 / 报错信息变化——状态码和长度不是效应本身。
- 单次响应变慢——时延要多样本对照（control 基线 vs probe 多次），单次慢是噪声。
- 扫描器/模板命中——工具结论是线索，不是证据。
- 上报者的截图或日志——复核要自己产生的观察。

算 proof（按类举例，核心是可观察的、与 control 有差异的效应）：

- 注入：布尔对照稳定翻转、时间对照多样本显著、或提取出与 control 不同的真实数据。
- XSS：payload 在目标上下文实际执行（浏览器侧观察到执行标记），不是仅反射。
- SSRF：目标发起的出站请求到达我方监听，且 control 不触发。
- 授权/IDOR：低权限账号拿到高权限/他人对象内容，换账号对照成立。
- 认证绕过：无凭据或错误凭据进入受保护功能，control 被拒。
- 文件上传：上传文件被服务端执行/解析并产生可观察效应，不是仅上传成功。
- RCE：命令输出回显或带外回调与注入值对应。

## 三态判定

- **reproduced**：control/probe 对照成立且换变量复现。证据必须包含对照本身。
- **fixed**：原命题的入口与 payload 完整重打，效应消失，且 control 证明入口仍活着（不是服务挂了/入口没了造成的假 fixed）。注意：fixed 会自动把 finding 改为已修复，判定前确认不是环境不可达。
- **inconclusive**：打不完或判不了——目标不可达、缺测试账号、环境与上报时不同、效应间歇。写明已检查什么、阻塞在哪、需要什么才能继续。inconclusive 不是弱 reproduced，不计数。

拿不准时降一态：reproduced 证据不足 → inconclusive；fixed 无法排除环境因素 → inconclusive。宁可未确认，不可误确认或误关闭。

## 复核纪律

- 不修改原 finding 的证据与报告；复核结论单独保存。
- 不因为上报者是「自己人」或 severity 高就放宽 proof 标准；severity 越高，proof 要求越严。
- 复核中发现新漏洞：走正常上报（record_fact / report_finding），不要塞进复核结论。
- 流量证据用 traffic_search / bind_finding_traffic 绑定复核自己产生的请求，role 用 verification；不要复用上报者的 traffic_refs 当复核证据。
