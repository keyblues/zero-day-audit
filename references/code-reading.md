# 快速读懂陌生代码库

> 0-day 猎手经常面对从未见过的框架/项目。30 分钟建立有效心智模型。

## 1. 五分钟定向（不要从第一行开始读）

```bash
# 项目是什么？
cat README.md | head -50
cat package.json composer.json pom.xml build.gradle go.mod Cargo.toml 2>/dev/null

# 入口在哪？
# Web: 路由定义
grep -rn "router\|@RequestMapping\|@app\.route\|Route::\|app\.get\|app\.post\|HandleFunc" -r src/ --include="*.java" --include="*.py" --include="*.php" --include="*.js" --include="*.go" | head -30

# 项目结构
find src/ -type f -name "*.java" -o -name "*.py" -o -name "*.php" -o -name "*.js" -o -name "*.go" | head -50

# 配置（安全相关）
find . -name "*.yml" -o -name "*.yaml" -o -name "*.env" -o -name "*.properties" -o -name "*.ini" -o -name "*.conf" | grep -v node_modules | grep -v vendor
```

## 2. Git 考古（找最近引入的 bug）

```bash
# 最近 3 个月新增的文件（审查最少 = 高概率藏 bug）
git log --since="3 months ago" --diff-filter=A --name-only --pretty=format: | sort -u | head -30

# 安全相关的 commit（修复可能不完整）
git log --all --oneline --grep="fix\|security\|vuln\|patch\|bypass\|inject\|xss\|sqli\|auth" | head -20

# 某个安全修复的 diff（检查是否修完整了）
git log --all --oneline --grep="fix.*sql\|fix.*inject\|fix.*auth" | head -5
git show <commit_hash>  # 看具体改了什么

# 谁在改安全相关代码？（新手改安全代码 = 高风险）
git log --since="6 months ago" --format="%an" -- "**/auth*" "**/security*" "**/filter*" | sort | uniq -c | sort -rn

# 被频繁修改的文件（不稳定 = 高概率有 bug）
git log --since="3 months ago" --name-only --pretty=format: | sort | uniq -c | sort -rn | head -20
```

## 3. 攻击面映射

```
按优先级排序:
1. 公开接口（无需认证的端点）→ 最高风险
2. 文件操作（上传/下载/处理）→ 路径穿越/RCE
3. 用户输入直接使用的地方 → 注入
4. 权限检查的"例外" → 越权
5. 第三方集成 → 信任边界
6. 定时任务/队列消费 → 输入可能不受控
7. 管理后台 → 功能强大但可能鉴权弱
```

```bash
# 找公开接口
grep -rn "permitAll\|anonymous\|@Public\|is_public\|no.auth\|skip.auth" -r src/ | head -20

# 找权限例外
grep -rn "exclude\|whitelist\|skip\|bypass\|except" -r src/ | grep -i "auth\|security\|filter\|middleware" | head -20

# 找文件操作
grep -rn "upload\|download\|file\|attachment\|export\|import" -r src/ | grep -i "controller\|handler\|route\|api" | head -20
```

## 4. 框架识别 + 已知陷阱

```
识别框架后，立即检查该框架的已知陷阱:

Spring Boot:
  → Actuator 端点暴露? (/actuator/env, /actuator/heapdump)
  → SpEL 表达式注入?
  → @DataScope AOP 中的 SQL 拼接?

Laravel:
  → DEBUG=true? (信息泄露)
  → whereRaw/orderByRaw 拼接?
  → Mass Assignment ($fillable/$guarded)?

Django:
  → DEBUG=True?
  → .raw()/.extra() 原始 SQL?
  → ALLOWED_HOSTS = ['*']?

Express/Node:
  → 原型链污染 (递归 merge)?
  → eval/new Function?
  → path.join 不防穿越?

ThinkPHP:
  → _method 覆盖? (5.0.x RCE)
  → 反序列化链?
  → 路由解析差异?

若依 (RuoYi):
  → ${} SQL 拼接?
  → 定时任务可控?
  → 文件下载路径穿越?
  → 默认口令 admin/admin123?
```

## 5. 数据流快速追踪

```
不要从 source 正向追踪（太慢）。从 sink 反向追踪:

1. 找到所有 sink（危险函数调用）
2. 对每个 sink，看参数从哪来
3. 参数是硬编码/常量？→ 安全，跳过
4. 参数来自函数参数？→ 继续追踪调用者
5. 参数来自用户输入？→ 检查中间有无净化
6. 无净化/可绕过 → 漏洞

反向追踪比正向快 10 倍，因为 sink 数量有限但 source 到 sink 的路径很多。
```

## 6. 大型项目分治策略

```
> 10 万行代码的项目:

1. 不要试图全部读完
2. 按模块切分，每个模块独立审计
3. 优先审计:
   - 处理用户输入的模块
   - 权限/认证模块
   - 文件操作模块
   - 最近修改的模块
4. 模块间的接口（信任边界）重点检查
5. 使用 grep/CodeQL 做全局 sink 扫描，然后逐个反向追踪
```

## 7. 读代码时的思维清单

```
每读一个函数，问:
□ 这个函数假设输入是什么格式/范围？假设成立吗？
□ 错误处理路径安全吗？（异常时是否泄露信息/跳过校验？）
□ 这个函数被谁调用？调用者是否满足前置条件？
□ 这个函数的输出被谁使用？使用者是否信任输出？
□ 并发调用这个函数会怎样？
□ 如果输入是 null/空/超长/特殊字符会怎样？
```
