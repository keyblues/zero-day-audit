# 跨边界攻击：语义差异与信任断裂

> 0-day 最密集的藏身处：两个组件/服务/层的交界处。
> 单个组件内部通常是安全的，边界处才是假设崩塌的地方。

## 1. 解析差异（同一输入，不同理解）

### URL 解析差异
```
http://evil.com\@internal.server
  → 浏览器: 访问 internal.server (反斜杠当路径分隔)
  → 某些后端: 访问 evil.com (@ 前是 userinfo)

http://evil.com%23@internal.server
  → 解析器 A: %23 是 # → 后面是 fragment → 访问 evil.com
  → 解析器 B: %23 是普通字符 → 访问 internal.server

http://127.0.0.1:80@evil.com
  → 某些解析器: userinfo 是 127.0.0.1:80 → 访问 evil.com
  → 另一些: 端口是 80@evil.com → 解析失败或访问 127.0.0.1
```

### JSON 解析差异
```
{"key": "value1", "key": "value2"}
  → Python json: 取最后一个 (value2)
  → PHP json_decode: 取最后一个
  → 某些 Java 库: 取第一个 (value1)
  → 某些 JS 库: 取最后一个
  → 安全影响: WAF 检查第一个，应用用最后一个

{"__proto__": {"admin": true}}
  → 普通解析: 只是一个键名
  → JS merge 操作: 原型链污染
```

### 路径规范化差异
```
/./path  /../path  //path  path/.  path/..
  → 不同组件在不同时机规范化
  → WAF 看到 /safe/../admin → 拒绝
  → 但如果 WAF 不解码而应用解码: /safe/%2e%2e/admin → WAF 放行

Windows vs Linux:
  \ 在 Windows 是路径分隔符，Linux 是普通字符
  C:\path 在 Windows 是绝对路径
  大小写: Windows 不敏感，Linux 敏感
```

### HTTP 请求解析差异
```
Content-Length vs Transfer-Encoding:
  → 前端代理看 CL，后端看 TE → 请求走私
  → TE: chunked 的大小写/空格变体: "Chunked" "chunked " "chunked\t"

Header 折叠:
  X-Forwarded-For: 1.2.3.4\r\n  2.3.4.5
  → 某些解析器认为是一个 header，某些认为是两个

参数优先级:
  ?id=1&id=2
  → PHP: 取最后一个 (2)
  → ASP.NET: 取第一个 (1)
  → Java Servlet: 取第一个
  → Node.js Express: 返回数组 ["1","2"]
```

## 2. 微服务信任断裂

### 内部接口无鉴权
```java
@RestController
@RequestMapping("/internal")  // "内网可信"假设
public class InternalController {
    @GetMapping("/users/{id}")
    public User getUser(@PathVariable Long id) {
        return userService.findById(id);  // 无权限检查
    }
}
// SSRF 可达 → 等价于未授权访问
```

### Header 伪造
```java
String userId = request.getHeader("X-User-Id");  // 客户端可伪造!
String internal = request.getHeader("X-Internal-User");
if ("true".equals(internal)) return adminData;  // 绕过鉴权

// 安全: 必须用 JWT/mTLS 验证，不能信任裸 Header
// 除非: API Gateway 剥离所有 X-* Header 后重新设置（需验证）
```

### Token 透传
```java
// 用户 Token 直接传给下游服务（scope 未限制）
headers.set("Authorization", "Bearer " + userToken);
restTemplate.exchange("http://payment-service/charge", ...);
// 下游服务用同一 Token 可做任何事

// 安全: Token Exchange (RFC 8693) 限制 audience + scope
```

### 服务间明文通信
```java
@FeignClient(url = "http://user-service:8080")  // HTTP!
ManagedChannelBuilder.forAddress(...).usePlaintext()  // gRPC 无 TLS
// 中间人可篡改服务间通信
```

## 3. 二阶注入（存储后触发）

```
用户输入 → 安全存储（此时无危害）→ 被另一接口取出 → 未转义使用

场景:
- 用户名含 SQL 片段 → 存入数据库 → 被管理后台查询时拼接 → SQL 注入
- 文件名含 ../ → 存入数据库 → 被下载接口拼接路径 → 路径穿越
- 评论内容含 <script> → 存入数据库 → 被管理面板渲染 → 存储型 XSS
- 模板变量含 {{}} → 存入数据库 → 被邮件模板渲染 → SSTI

检测: 不只追踪 source→sink 的直接路径
      还要追踪: source→存储→(另一请求)→取出→sink
```

## 4. 中间件/代理层差异

### Nginx + 后端
```
Nginx: location /admin { deny all; }
后端: /Admin /ADMIN /admin/ /admin/. /admin%2f
  → Nginx 精确匹配 /admin，但后端路由可能匹配变体

Nginx: location /api/ { proxy_pass http://backend/; }
  → /api/../internal → Nginx 规范化为 /internal → 不匹配 /api/
  → 但某些配置下 Nginx 不规范化 → 后端收到 /api/../internal
```

### CDN/缓存层
```
Cache-Key 不包含某 Header → 不同用户共享缓存 → 缓存投毒
X-Forwarded-Host 影响缓存 Key → 注入恶意 Host → 缓存污染
不同 URL 规范化 → 同一内容不同缓存 Key → 缓存绕过
```

## 5. 跨语言边界

```
Java 调用 Python (JNI/Process):
  → Java 侧校验了输入，但 Python 侧对同一输入有不同理解

Go 调用 C (CGO):
  → Go 的 string 含 \0 → C 侧截断 → 绕过校验

前端 JS → 后端 Java:
  → JS: Number.MAX_SAFE_INTEGER + 1 → 精度丢失
  → Java: 收到不同数值

Protobuf/gRPC:
  → 未知字段处理差异
  → 默认值语义差异（0 vs 未设置）
```

## 6. 检测命令

```bash
# 找 Header 信任
grep -rn "getHeader\|request\.headers\|X-User\|X-Internal\|X-Forwarded" -r src/

# 找内部接口
grep -rn "/internal\|/private\|/admin" -r src/ | grep -v "test\|spec"

# 找服务间调用
grep -rn "restTemplate\|feignClient\|HttpClient\|grpc\|usePlaintext" -r src/

# 找存储后使用（二阶）
grep -rn "save\|insert\|create" -r src/  # 存储点
grep -rn "find\|select\|get.*ById" -r src/  # 取出点 → 追踪是否未转义使用
```
