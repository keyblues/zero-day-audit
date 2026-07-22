# 工具链集成

> 工具辅助人工审计，不替代。用工具做广度覆盖，用人脑做深度推理。

## 1. Semgrep（推荐首选）

### 快速扫描
```bash
# 多语言自动规则
semgrep scan --config auto src/

# 特定语言
semgrep scan --config p/java src/
semgrep scan --config p/python src/
semgrep scan --config p/php src/
semgrep scan --config p/javascript src/
semgrep scan --config p/golang src/
```

### 自定义规则验证假设
```yaml
# 例: 找所有 MyBatis ${} 拼接
rules:
  - id: mybatis-dollar-interpolation
    patterns:
      - pattern: ${...}
    paths:
      include: ["**/*.xml"]
    message: "MyBatis ${} direct interpolation - potential SQL injection"
    severity: ERROR

# 例: 找所有未参数化的 SQL
rules:
  - id: raw-sql-concat
    patterns:
      - pattern: |
          $DB.query($SQL + $INPUT)
    message: "SQL string concatenation"
    severity: ERROR
```

### 何时用 Semgrep
```
✅ 全局 sink 扫描（找所有危险函数调用）
✅ 验证"这个模式在项目中出现了多少次"
✅ 修复后验证"是否还有遗漏"
❌ 不要用它替代手动追踪（它不理解业务逻辑）
```

## 2. CodeQL（深度分析）

### 适用场景
```
✅ 跨文件/跨函数的数据流分析
✅ 复杂的 source→sink 路径查询
✅ 变体分析（"找到所有类似这个漏洞的模式"）
❌ 不适合快速扫描（需要编译/构建数据库）
```

### 常用查询
```ql
// Java: 找所有从 HTTP 参数到 SQL 执行的路径
import java
import semmle.code.java.dataflow.TaintTracking

from HttpRequest req, SqlExecution sql
where TaintTracking::localFlow(req.getParameter(), sql.getAnArgument())
select sql, "SQL injection from " + req.getParameter()

// Python: 找所有 eval/exec 调用
import python
from Call c
where c.getFunc().(Name).getId() in ["eval", "exec"]
select c, "Dynamic code execution"
```

## 3. 调试器验证

### 竞态条件验证
```python
# Python: 在关键位置插入延迟放大竞态窗口
import time
# 在 check 和 act 之间插入
balance = get_balance(uid)  # CHECK
time.sleep(2)               # 放大窗口
deduct(uid, amount)         # ACT

# 然后并发发送两个请求，观察是否都通过 CHECK
```

### 框架行为验证
```
不确定框架怎么处理某个输入？不要猜，直接测:

1. 搭建最小复现环境
2. 发送边界输入
3. 观察实际行为（断点/日志/响应）
4. 对比与代码审计的假设是否一致

例: 不确定 Spring 对重复参数的处理
→ 发送 ?id=1&id=2 → 断点看 @RequestParam 取到的是 1 还是 2 还是数组
```

## 4. Git 工具

```bash
# 找引入 bug 的 commit
git log -p --follow -S "危险函数名" -- path/to/file

# 找安全修复（可能不完整）
git log --all --oneline --grep="fix\|security\|vuln\|patch" | head -20

# 对比两个版本的安全相关变更
git diff v1.0..v2.0 -- "**/auth*" "**/security*" "**/filter*"

# 找最近被删除的安全检查（可能是误删）
git log -p --all -S "check\|validate\|verify\|sanitize" --diff-filter=D | head -50

# blame 找谁写的（联系上下文理解意图）
git blame -L 42,60 src/auth/handler.java
```

## 5. 依赖审计

```bash
# Java
mvn dependency:tree | grep -i "fastjson\|log4j\|shiro\|spring"
mvn dependency-check:check

# Node.js
npm audit
npm ls --depth=0
npx lockfile-lint --path package-lock.json --allowed-hosts npm

# Python
pip-audit
safety check
pip list --outdated

# Go
go list -m all
govulncheck ./...

# 通用
grep -rn "version\|require\|import" package.json pom.xml requirements.txt go.mod | head -30
```

## 6. 工具使用原则

```
1. 工具做广度，人脑做深度
   → Semgrep 找 100 个 sink → 人脑追踪 10 个最可疑的

2. 工具结果只是线索，不是结论
   → Semgrep 报的 SQL 注入 → 必须手动验证可控性

3. 工具找不到的才最危险
   → 业务逻辑漏洞、竞态条件、语义差异 → 只能靠人脑

4. 修复验证必须用工具
   → 修了一个 SQL 注入 → Semgrep 全局扫是否还有同模式
```
