# 现代攻击面

> 传统 Web 审计之外的新攻击面。这些是 AI 训练数据中覆盖不足的领域。

## GraphQL

### 特有攻击
```
Introspection 泄露:
  query { __schema { types { name fields { name } } } }
  → 获取完整 API 结构（生产环境应禁用）

批量查询 DoS:
  query { a: login(pass:"a") b: login(pass:"b") ... z: login(pass:"z") }
  → 一次请求触发 N 次操作，绕过速率限制

别名滥用:
  query { a1: user(id:1) a2: user(id:2) ... a10000: user(id:10000) }
  → 一次请求枚举所有用户

深度嵌套 DoS:
  query { user { friends { friends { friends { ... 1000层 } } } } }
  → 指数级查询复杂度

Authorization 绕过:
  直接查询嵌套对象绕过顶层权限检查
  query { user(id:1) { orders { paymentInfo } } }
  → orders 可能没有独立鉴权

Mutation 原子性:
  批量 mutation 部分成功部分失败 → 状态不一致
```

### 检测
```bash
grep -rn "graphql\|@Query\|@Mutation\|@Resolver\|typeDefs\|resolvers" -r src/
# 检查: 深度限制? 复杂度限制? 批量限制? introspection 禁用? 字段级鉴权?
```

## gRPC / Protobuf

### 特有攻击
```
未知字段处理:
  → 旧版本服务收到新字段 → 忽略? 转发? 存储?
  → 如果转发到下游 → 可能注入未预期参数

默认值语义:
  → Protobuf3: 未设置 = 默认值(0/""/false)
  → 0 是"未设置"还是"合法值"？→ 权限绕过

Any 类型:
  → google.protobuf.Any 可包含任意消息类型
  → 如果反序列化不校验 type_url → 类型混淆

Metadata 注入:
  → gRPC metadata 类似 HTTP headers
  → 内部 metadata 是否被客户端可控？

反射服务:
  → grpc.reflection.v1alpha.ServerReflection
  → 暴露所有服务定义（生产环境应禁用）
```

### 检测
```bash
grep -rn "grpc\|protobuf\|proto\.\|ServerReflection\|usePlaintext" -r src/
# 检查: TLS? 反射服务禁用? Any 类型校验? metadata 过滤?
```

## WebSocket

### 特有攻击
```
跨站 WebSocket 劫持 (CSWSH):
  → WebSocket 握手是 HTTP GET + Upgrade
  → 浏览器自动携带 Cookie
  → 如果服务端只靠 Cookie 鉴权，无 Origin 校验 → 跨站劫持

消息注入:
  → WebSocket 消息无 CSRF token 保护（通常）
  → 如果消息处理有状态变更操作 → 等价于无 CSRF 防护

广播放大:
  → 一条消息触发向所有连接广播 → DoS

降级攻击:
  → 强制 WebSocket 降级到 HTTP 长轮询 → 绕过 WebSocket 特有安全控制
```

### 检测
```bash
grep -rn "WebSocket\|ws://\|wss://\|onmessage\|upgrade" -r src/
# 检查: Origin 校验? 消息鉴权? 速率限制? 输入校验?
```

## HTTP/2 特有

```
流复用走私:
  → 同一 TCP 连接上的多个流
  → 前端代理和后端对流的边界理解不同 → 请求走私变体

HPACK 注入:
  → HTTP/2 头部压缩
  → 动态表中的条目可被后续请求引用
  → 攻击者在一个流中注入头部 → 另一个流中引用

CONNECT 方法:
  → HTTP/2 CONNECT 可建立隧道
  → 如果代理不限制 → SSRF/隧道

优先级攻击:
  → 流优先级设置导致资源分配不均 → DoS
```

## 供应链攻击

### 依赖混淆
```
内部包名: @company/auth-lib (私有 registry)
攻击者: 在 npm/PyPI 注册同名包 auth-lib (公共 registry)
如果构建系统优先解析公共 registry → 安装恶意包

检测:
- .npmrc / pip.conf 是否配置了 scope → registry 映射
- lockfile 中的 resolved URL 是否指向预期 registry
- 是否有 lockfile-lint 或类似工具
```

### Lockfile 篡改
```
package-lock.json / yarn.lock / go.sum 被修改:
- 依赖版本被替换
- resolved URL 指向恶意源
- integrity hash 被更新为恶意包的 hash

检测:
- CI 中是否验证 lockfile 完整性
- 是否使用 --frozen-lockfile / --immutable
- go.sum 是否被 git 追踪
```

### 维护者接管
```
流行包的原维护者不活跃 → 攻击者请求接管 → 注入恶意代码
案例: event-stream (npm), ua-parser-js, colors/faker

检测:
- 依赖的维护者是否近期变更
- 新版本是否有异常代码变更
- 是否锁定精确版本（不用 ^ 或 ~）
```

## Serverless

```
事件注入:
  → Lambda/Cloud Function 的触发事件可被伪造
  → S3 事件通知中的 key 可包含特殊字符 → 路径穿越

权限过宽:
  → Lambda 执行角色有 * 权限
  → 一个函数被攻破 → 横向到所有 AWS 资源

冷启动泄露:
  → /tmp 目录在冷启动间共享
  → 上一个请求的临时文件可能被下一个请求读取

超时 DoS:
  → 构造使函数执行超时的输入
  → 并发调用 → 耗尽并发配额 → 拒绝服务

环境变量注入:
  → 如果环境变量可被低权限用户设置
  → 覆盖数据库连接串/API 密钥
```

## 检测命令汇总

```bash
# GraphQL
grep -rn "graphql\|typeDefs\|resolvers\|introspection" -r src/

# gRPC
grep -rn "grpc\|protobuf\|usePlaintext\|ServerReflection" -r src/

# WebSocket
grep -rn "WebSocket\|ws://\|wss://\|socket\.io\|onmessage" -r src/

# 供应链
cat package-lock.json | grep "resolved" | grep -v "registry.npmjs.org"
cat go.sum | head -20
pip-audit 2>/dev/null || echo "pip-audit not installed"
npm audit 2>/dev/null || echo "npm audit not available"
```
