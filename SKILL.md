---
name: zero-day-audit
description: |
  0-day vulnerability hunting through white-box code audit. Unified entry for all security code review.
  Use when: auditing source code for unknown vulnerabilities, hunting 0-days, deep security review,
  finding exploitable bugs, reviewing code before pentest, analyzing attack surface of a codebase,
  tracing data flows to find injection/RCE/auth-bypass/logic-flaws/race-conditions/memory-corruption.
  Triggers: 代码审计, 安全审计, 0day, 漏洞挖掘, code audit, security review, find vulnerabilities,
  hunt bugs, exploit chain, 审计这个项目, 挖洞, 白盒审计, /audit, 审计代码, 找漏洞.
  NOT for: fixing a known CVE, adding security features, compliance checking, threat modeling diagrams.
  Covers: Java, PHP, Python, Go, JavaScript/TypeScript, C/C++, .NET, Ruby, Rust, Solidity.
  Methodology: Assumption-falsification, evidence-based confirmation, exploit-chain construction,
  static+dynamic dual-track, variant analysis from known bugs.
---

# Zero-Day Audit

> 不是匹配已知模式，是证伪开发者的隐式假设。

## §0 核心哲学

```
漏洞 = 开发者假设为真 ⊕ 实际为假
```

每个 bug 的根因都是一个错误假设。审计 = 识别假设 → 证伪它。

## §1 上下文构建（先理解，再猎杀）

> 不要边读边找漏洞。先建心智模型，再切换猎杀模式。

1. **定向**: 识别模块/入口/参与者/关键状态变量。不假设行为，只记录结构。
2. **微分析**: 每个非平凡函数记录 ≥3 不变量、≥5 假设、≥3 风险点。遇到调用跳进去（外部调用 = 敌对直到证明否则）。
3. **全局重建**: 状态流（谁读/写）、工作流（端到端）、信任边界、脆弱点聚类。

**反合理化**（禁止给自己找的借口）:

| 借口 | 应该做的 |
|------|---------|
| "大概理解了" | 逐行分析，大概 = 遗漏边界 |
| "这函数很简单" | 简单函数组合出复杂 bug |
| "外部调用没问题" | 敌对建模，直到证明否则 |
| "有 WAF/Filter" | 验证防护完整性 |
| "CVE 已修" | 验证修复 + 搜同根因变体 |
| "花太长时间了" | 慢就是快，匆忙 = 幻觉 |

## §2 收敛：从百万行到 50 行

### 高价值信号（看到就深入）

手动拼接进 SQL/命令/路径/URL · 自定义解析器 · `unsafe`/`reflect`/`eval`/动态调用 · 跨语言边界(JNI/FFI/CGO/RPC) · 手动加密/签名 · 配置驱动逻辑 · 异步/回调/队列 · 注解/AOP 隐式数据流

### 0-day 高概率藏匿点（按经验排序）

1. **最近 3 个月新增代码**（审查最少）— `git log --since="3 months ago" --diff-filter=A`
2. **错误处理/异常路径**（测试最少）— catch/except/recover 块
3. **自定义解析器**（不用标准库）— 手写 JSON/XML/URL/协议解析
4. **序列化/反序列化边界** — 类型假设最脆弱的地方
5. **权限检查的"例外"** — "这个接口不需要鉴权因为..."
6. **文件上传/下载/处理链** — 路径、类型、大小假设
7. **第三方集成胶水代码** — 两侧假设不一致
8. **迁移/兼容/降级代码** — 新旧逻辑共存
9. **配置解析** — YAML/XML/env 的隐式行为
10. **"临时"修复** — TODO/FIXME/HACK/WORKAROUND 注释

### 统计驱动优先级

88,636 个真实漏洞的高频危险参数名：`id(56) > sort_id(37) > username(33) > stid(32) > password(30) > name(30) > type(18)`

## §3 八大推理引擎

### E1: 语义差异
两个组件对同一输入产生不同理解。WAF≠后端解析、URL 解析器差异、JSON 重复键、路径规范化差异、字符集(GBK 宽字节)。

### E2: 状态断裂 (TOCTOU)
校验时状态 ≠ 使用时状态。check-then-act 并发窗口、文件校验后被替换、余额检查后已被扣。

### E3: 类型谎言
类型系统声称的 ≠ 运行时实际的。PHP `"0e123"=="0e456"`、Java 反序列化注入非预期类型、JS 原型链污染、Python pickle `__reduce__`。

### E4: 边界涌现
单个组件安全，组合后不安全。微服务 A 校验 B 不校验、中间件顺序绕过、CDN 缓存投毒、两个安全正则组合 ReDoS。

### E5: 信任传递
A 信任 B，B 信任 C → A 隐式信任 C？`X-User-Id` 伪造、Token 透传、文件上传→被另一服务执行、数据库存储→另一接口未转义输出（二阶注入）。

### E6: 假设否定
开发者假设"不会发生"的事。负数金额、并发请求、修改隐藏字段、跳过步骤、SSRF 达内网、枚举无文档 API。

### E7: 动态验证推理
静态分析发现可疑 → 构造输入验证。差分测试（两实现同规范，输出不同=bug）、边界 fuzz（极值/空/超长/特殊字符）、并发重放（N 个相同请求同时发）、状态机遍历（所有状态迁移路径）。详见 `references/dynamic-analysis.md`。

### E8: 攻击者逆向思维
不问"这里有什么漏洞"，问"如果我要破坏这个系统，我会怎么做？"。从目标倒推：要 RCE → 需要什么原语 → 哪个入口能给我这个原语 → 怎么绕过防护。两个"不是漏洞"的行为组合 = 漏洞。详见 `references/audit-heuristics.md`。

## §4 确认协议

**可疑 ≠ 漏洞。** 六维全满足才是确认漏洞：

| 维度 | 要求 | 缺失 → |
|------|------|--------|
| 可达 | 真实外部入口 | 线索 |
| 可控 | 用户可控参数+来源+绑定方式 | 线索 |
| 可传播 | source→sink 调用链，无有效阻断 | 线索 |
| 可利用 | sink 语义在当前上下文有真实影响 | 线索 |
| 可复现 | Payload + 完整 HTTP 请求包 | 线索 |
| 影响成立 | 具体越权/泄露/绕过/写入 | 线索 |

可利用性: ✅已确认 / ⚠️待验证 / ❌不可利用(Kill Switch) / 🔍环境依赖

## §5 证据系统

每条发现必须有证据链（允许"待验证"，禁止无证据结论）：

```
EVID_SOURCE      用户输入进入点 (file:line)
EVID_PROPAGATION 传播路径（逐跳）
EVID_SINK        危险操作执行点 (file:line)
EVID_SANITIZER   净化措施（有/无/可绕过）
EVID_BRANCH      到达 sink 的分支条件
EVID_AUTH        鉴权状态
```

## §6 误报 Kill Switch

| 条件 | 降级 | 陷阱 |
|------|------|------|
| enum/Integer/Long 强类型参数 | Info | — |
| Controller 首行白名单 | Low | 验证覆盖所有路径 |
| ORM 参数化(`#{}`,`:param`) | Info | 无`${}`混用 |
| 全局 Security Filter | Low | 无 exclude |
| `@PreAuthorize`+`@EnableGlobalMethodSecurity` | Low | 配置确实生效 |
| `hash_equals`/恒定时间比较 | Info | — |

Critical 即使触发 Kill Switch 仍需人工复核。

## §7 攻击路径优先级

```
总分 = 认证(0-3) + 复杂度(0-3) + 社工(0-3) + 门槛(0-3)
P0(10-12) 立即修复 | P1(7-9) 优先 | P2(4-6) 计划 | P3(0-3) 知晓
```

## §8 变体生成 + 利用链

**变体**: 同模式异位 → 同根异表 → 同组件异入口 → 同框架异版本 → 上下游联动

**利用链**: 单个漏洞输出 = 另一个漏洞输入？链路可利用性 = 最弱环节。详见 `references/exploit-chains.md`。

## §9 元认知（审计完整性）

- **反确认偏见**: 找到一个 SQLi 后不要只找 SQLi。每轮审计结束前，强制过一遍所有推理引擎。
- **完整性自检**: 每个入口点是否都追踪了？每个 sink 是否都反向追踪了？每个信任边界是否都检查了？
- **深度 vs 广度**: 发现可疑 → 深挖（追踪完整调用链）。无可疑 → 扩大（换推理引擎/换攻击面）。
- **Nday 变体法**: 已知漏洞 → 提取根因模板 → 在当前代码搜同根因变体（不是复现旧 PoC）。
- **git 考古**: `git log --all --grep="fix\|security\|vuln\|patch\|bypass"` → 修复可能不完整。

## §10 输出格式

```markdown
### [P{0-3}] {漏洞类型} - {位置}
| 维度 | 证据 |
|------|------|
| 可达 | {入口} |
| 可控 | {参数} ← {来源} |
| 传播 | {file:line} → ... → {file:line} |
| Sink | {函数} @ {file:line} |
| 净化 | {无/可绕过: 原因} |
| 鉴权 | {无需/需登录/需ADMIN} |
| 可利用性 | ✅/⚠️/❌/🔍 |

#### PoC
```http
{METHOD} {path} HTTP/1.1
Host: {target}
{headers}

{payload}
```
#### 修复
{代码替换 + 搜索遗漏的 grep}
```

## §11 参考文档（按需加载）

| 文件 | 加载时机 |
|------|----------|
| `references/audit-heuristics.md` | 首次审计/需要推理捷径时（强烈推荐） |
| `references/language-traps.md` | 审计特定语言时 |
| `references/bypass-trees.md` | 发现防护需验证绕过时 |
| `references/cross-boundary.md` | 审计微服务/跨组件交互时 |
| `references/race-state.md` | 审计并发/状态机/幂等性时 |
| `references/logic-patterns.md` | 审计业务逻辑/支付/认证流程时 |
| `references/exploit-chains.md` | 构造利用链时 |
| `references/sink-reference.md` | 需要特定语言 sink 速查时 |
| `references/dynamic-analysis.md` | 需要动态验证/fuzz/差分测试时 |
| `references/modern-attack-surface.md` | 审计 GraphQL/gRPC/WebSocket/供应链/Serverless 时 |
| `references/auth-deep-dive.md` | 审计 OAuth/JWT/SAML/MFA/Session 时 |
| `references/code-reading.md` | 面对陌生代码库/大型项目时 |
| `references/toolchain.md` | 需要 CodeQL/Semgrep/调试器辅助时 |

## §12 安全边界

- 只使用无害证明 Payload（只读、布尔差异、受控回显）
- 不输出删除/截断/后门/反弹 shell/横向移动 Payload
- Host/Cookie/凭据默认占位符
- 必须破坏性操作才能证明 → 写为"高风险线索"

## §13 执行流程

```
1. 侦察: 技术栈、框架、入口点、信任边界
2. 上下文: §1 建立心智模型（不找漏洞）
3. 收敛: §2 信号定位热区
4. 推理: §3 八大引擎逐一应用
5. 动态: 静态可疑 → §3-E7 动态验证
6. 确认: §4 六维判定（不满足 = 线索）
7. 链化: §8 串联孤立发现
8. 变体: §8 推导同族
9. 自检: §9 元认知完整性检查
10. 排序: §7 攻击路径评分
11. 输出: §10 格式，P0 在前
```

**反降级**: 用户指定深度审计时，不得因项目规模大而自行降级。
