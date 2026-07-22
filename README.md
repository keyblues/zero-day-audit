# 🔍 Zero-Day Audit Skill

> 0-day 漏洞挖掘统一代码审计 Skill — 为 AI Agent 打造的猎手思维框架

**不是找已知漏洞模式，是证伪开发者的隐式假设。**

## ✨ 特色

| | |
|---|---|
| 🧠 **假设证伪驱动** | 每个 bug 的根因都是一个错误假设，审计 = 识别假设 → 证伪它 |
| 🔬 **证据链确认** | 六维判定（可达/可控/可传播/可利用/可复现/影响成立），缺一维 = 线索不是漏洞 |
| ⛓️ **利用链构造** | 单个漏洞输出 = 另一个漏洞输入，链路可利用性 = 最弱环节 |
| 🧬 **变体推导** | 发现一个 → 系统性推导同族变体 |
| 🛡️ **防幻觉** | EVID_* 证据点系统 + 误报 Kill Switch + 反合理化规则 |
| 🌐 **9 语言覆盖** | Java / PHP / Python / Go / JS / C/C++ / .NET / Ruby / Rust |

## 📦 安装

```bash
# 克隆到 Codex skills 目录
git clone https://github.com/keyblues/zero-day-audit.git ~/.codex/skills/zero-day-audit
```

## 🚀 使用

在 Codex 新会话中：

```
审计这个项目的代码安全
```

触发词：`代码审计` / `安全审计` / `0day` / `漏洞挖掘` / `code audit` / `/audit`

## 📁 结构

```
zero-day-audit/
├── SKILL.md                          ← 认知引擎（14 章节）
├── agents/openai.yaml                ← UI 元数据
└── references/                       ← 13 个深度知识文件
    ├── audit-heuristics.md           审计启发式（Trail of Bits + 智能合约）
    ├── language-traps.md             语言隐式行为陷阱（9 语言）
    ├── sink-reference.md             多语言 Sink + EVID 证据系统
    ├── cross-boundary.md             跨边界语义差异攻击
    ├── race-state.md                 竞态与状态机
    ├── modern-attack-surface.md      GraphQL/gRPC/WS/HTTP2/供应链/Serverless
    ├── auth-deep-dive.md             OAuth/JWT/SAML/MFA/Session 深度
    ├── code-reading.md               快速读懂陌生代码 + Git 考古
    ├── bypass-trees.md               绕过决策树
    ├── toolchain.md                  Semgrep/CodeQL/调试器/Git 集成
    ├── logic-patterns.md             业务逻辑漏洞模式
    ├── dynamic-analysis.md           差分测试/Fuzz/并发验证
    └── exploit-chains.md             利用链构造
```

## 🧠 核心方法论

### 八大推理引擎

| 引擎 | 核心问题 |
|------|---------|
| E1 语义差异 | 两个组件对同一输入理解一致吗？ |
| E2 状态断裂 | 校验时的状态 = 使用时的状态吗？ |
| E3 类型谎言 | 类型系统声称的 = 运行时实际的吗？ |
| E4 边界涌现 | 单个安全，组合后还安全吗？ |
| E5 信任传递 | A 信任 B，B 信任 C → A 隐式信任 C？ |
| E6 假设否定 | 开发者假设"不会发生"的事，能发生吗？ |
| E7 动态验证 | 静态可疑 → 构造输入验证 |
| E8 逆向思维 | 如果我要破坏这个系统，我会怎么做？ |

### 确认协议

可疑 ≠ 漏洞。六维全满足才是确认漏洞：

```
可达 → 可控 → 可传播 → 可利用 → 可复现 → 影响成立
```

## 📚 知识来源

融合提炼自多个代码审计项目的精华：

- [3stoneBrother/code-audit](https://github.com/3stoneBrother/code-audit) — 攻击路径评分、误报 Kill Switch、WooYun 统计
- [0xShe/PHP-Code-Audit-Skill](https://github.com/0xShe/PHP-Code-Audit-Skill) — EVID 证据系统、利用链串联、PHP 弱类型
- [RuoJi6/java-audit-skills](https://github.com/RuoJi6/java-audit-skills) — 六维有效性判定
- [fr33d3m0n/threat-modeling](https://github.com/fr33d3m0n/threat-modeling) — 渐进式上下文加载
- [trailofbits/skills](https://github.com/trailofbits/skills) — 上下文构建方法论、反合理化
- [OpenCoreCH/smart-contract-auditing-heuristics](https://github.com/OpenCoreCH/smart-contract-auditing-heuristics) — 通用审计启发式

## ⚖️ 安全边界

- 只使用无害证明 Payload（只读、布尔差异、受控回显）
- 不输出破坏性 Payload
- 仅用于授权代码审计和防御性安全验证

## 📜 License

MIT
