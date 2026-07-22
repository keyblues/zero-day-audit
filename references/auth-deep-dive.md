# 认证授权深度攻击

> 不是"检查有没有鉴权"，是理解认证协议的每个假设然后证伪。

## OAuth 2.0 / OIDC 攻击流

### Authorization Code 拦截
```
攻击: 拦截 redirect_uri 中的 authorization_code
条件: redirect_uri 校验不严格

绕过 redirect_uri 校验:
- 路径穿越: https://legit.com/callback/../../../attacker
- 子域名: https://evil.legit.com/callback (子域名接管)
- 参数注入: https://legit.com/callback?redirect=https://evil.com
- 片段: https://legit.com/callback%23@evil.com
- 开放重定向: https://legit.com/redirect?url=https://evil.com
- 端口: https://legit.com:8443/callback
```

### PKCE 绕过
```
如果未强制 PKCE (code_challenge):
- 拦截 authorization_code → 直接用 code 换 token
- 移动端/SPA 尤其危险

如果 PKCE 实现有缺陷:
- code_verifier 未绑定 session → 用别人的 verifier
- plain 方法而非 S256 → code_challenge = code_verifier (无保护)
```

### Token 泄露
```
Referer 泄露:
  → 带 access_token 的页面跳转到外部 → Referer 头包含 token

Fragment 泄露:
  → implicit flow: token 在 URL fragment 中
  → 浏览器历史/日志/Referer 可能记录

Token 复用:
  → refresh_token 无绑定 → 泄露后可无限刷新
  → access_token 无 audience 限制 → 可用于任何服务
```

## JWT 深度攻击

### 算法混淆
```
RS256 → HS256:
  → 服务端用 RSA 公钥验证
  → 攻击者将 alg 改为 HS256
  → 用公钥（已知）作为 HMAC 密钥签名
  → 如果服务端不校验 alg 与预期一致 → 绕过

none 算法:
  → {"alg":"none","typ":"JWT"}.payload.
  → 某些库接受空签名

检测: 服务端是否硬编码预期算法？是否拒绝 alg 不匹配？
```

### kid 注入
```
kid (Key ID) 参数可控:
- kid 用于查找密钥文件路径 → 路径穿越: kid=../../dev/null
- kid 用于 SQL 查询 → SQL 注入: kid=1' UNION SELECT 'attacker_key
- kid 用于 LDAP 查询 → LDAP 注入
```

### jku/x5u SSRF
```
jku (JWK Set URL): JWT header 中指定密钥来源 URL
x5u (X.509 URL): 指定证书 URL
→ 如果服务端从这些 URL 获取密钥 → SSRF
→ 攻击者指向自己的 URL → 提供自己的公钥 → 签名验证通过
```

### 其他 JWT 问题
```
exp 未校验: 过期 token 仍有效
nbf 未校验: 未来生效的 token 提前使用
iss 未校验: 来自其他服务的 token 被接受
aud 未校验: 发给其他服务的 token 被接受
签名未校验: 直接修改 payload 不重新签名
```

## SAML 攻击

### XML 签名包装 (XSW)
```
SAML 断言是 XML，XML 签名有已知攻击:
- 在已签名的断言后追加未签名的断言
- 某些解析器验证签名但使用未签名的部分
- 8 种 XSW 变体 (XSW1-XSW8)

检测: XML 解析器是否只使用被签名覆盖的元素？
```

### 注释注入
```
SAML NameID 中插入 XML 注释:
  admin<!-- -->@evil.com
  → 某些解析器: 用户名 = "admin"
  → 签名验证: 包含完整字符串 → 通过
  → 实际认证: 使用 "admin" → 绕过
```

### XXE in SAML
```
SAML 请求是 XML → 如果未禁用外部实体 → XXE
检测: XML 解析器配置是否禁用 DTD/外部实体？
```

## Session 管理

### Session 固定
```
攻击: 预设 Session ID 给受害者
- URL 参数: https://target/login?PHPSESSID=attacker_session
- 如果登录后不重新生成 Session ID → 攻击者用同一 ID 登录

检测: 登录后是否调用 session_regenerate_id / request.changeSessionId？
```

### Remember-Me Token
```
常见问题:
- Token = base64(username:password) → 解码即得凭证
- Token 无过期时间 → 永久有效
- Token 未绑定设备/IP → 泄露后任意使用
- Token 验证只查存在性不查有效性

检测: remember-me token 的生成/验证/过期/撤销逻辑
```

### 并发 Session
```
问题:
- 修改密码后旧 Session 是否失效？
- 登出是否只清除客户端还是服务端也销毁？
- 多设备登录是否有数量限制？
- Session 超时是绝对超时还是滑动超时？
```

## MFA 绕过

```
直接跳过: 认证后直接访问 /dashboard 而不经过 /mfa/verify
响应篡改: 拦截 {"mfa_required":true} 改为 {"mfa_required":false}
备份码爆破: 备份码通常是 8-10 位数字，无速率限制可爆破
TOTP 重放: 同一 TOTP code 在 30s 窗口内可重复使用
MFA 疲劳: 反复推送通知直到用户批准
SIM Swap: 短信 MFA 可被 SIM 卡劫持绕过
```

## 检测命令

```bash
# JWT
grep -rn "jwt\|jsonwebtoken\|JwtUtil\|parseToken\|verify.*token\|alg.*none" -r src/

# OAuth
grep -rn "redirect_uri\|authorization_code\|code_challenge\|pkce\|state=" -r src/

# SAML
grep -rn "saml\|SAMLResponse\|NameID\|xml.*sign\|validateSignature" -r src/

# Session
grep -rn "session_regenerate\|changeSessionId\|setMaxInactiveInterval\|remember.me" -r src/

# MFA
grep -rn "mfa\|totp\|two.factor\|backup.code\|otp\|authenticator" -r src/
```
