# 业务逻辑漏洞模式库

> 来自 8,292 个真实逻辑漏洞案例提炼。
> 逻辑漏洞无法被扫描器发现，只能靠理解业务流程。

## 密码重置（4 种攻击模式）

### A: 验证码回显
```
请求发送验证码 → 响应包直接包含明文验证码
检测: POST /sendSmsCode → 检查 response body 是否含 code/verifyCode 字段
```

### B: 验证码与用户解绑
```
用自己手机号获取验证码 A → 对目标账号发起重置 → 用验证码 A 通过验证
根因: 验证码只校验有效性，未校验归属用户
检测: 验证码是否绑定 session/userId
```

### C: 步骤可跳过
```
正常: 输入账号 → 身份验证 → 重置密码
攻击: 直接访问第 3 步 URL / 修改前端 DOM
根因: 后端未校验前置步骤完成状态
检测: 每个步骤是否独立校验前置条件
```

### D: 凭证参数可控
```
POST /resetPassword  username=victim&newPassword=hacked
根因: 重置目标来自客户端参数而非 session
检测: 用户标识是否从 session/token 获取
```

## 越权访问矩阵

### 水平越权 (IDOR)
```
GET /address/edit/?addid=100001  → 自己的
GET /address/edit/?addid=100002  → 他人的 (无 owner 校验)

检测: 每个资源操作是否校验 WHERE owner_id = current_user
关键: 不只是 GET，UPDATE/DELETE 更危险
```

### 垂直越权
```
POST /updateUser  user.aid=3 (普通用户)
POST /updateUser  user.aid=1 (超管)  ← 角色字段可控

检测: 角色/权限字段是否允许客户端设置
Mass Assignment: request->all() 直接写入模型
```

### 越权测试矩阵
| 操作 | 方法 | 风险 |
|------|------|------|
| 查看 | 替换资源 ID | 中 |
| 修改 | 替换资源 ID + 数据 | 高 |
| 删除 | 替换资源 ID | 严重 |
| 创建 | 替换归属用户 ID | 高 |

## 支付/金额篡改

```
价格参数可控: POST /order  price=100 → price=0.01
数量负数: count=1 → count=-1 (退款效果)
优惠叠加: 同一优惠券并发使用 (竞态)
回调伪造: 支付回调未验签 → 伪造成功通知
```

**检测要点**:
- 金额是否由服务端从数据库计算（而非客户端传入）
- 订单是否有签名防篡改
- 支付回调是否验证签名 + 二次查询支付网关
- 交易是否幂等（同一 transaction_id 不重复入账）

## 验证码绕过

```
不刷新: 同一验证码可反复使用
不失效: 验证成功后不清除
可爆破: 4位数字 + 无频率限制
客户端: 验证码校验在前端（响应中返回）
Cookie: 验证码存在 Cookie 中可修改
```

## 认证绕过

```
Cookie 伪造: Cookie 中 user=admin 直接设置身份
响应篡改: 拦截 {"status":"0"} 改为 {"status":"1"} → 客户端放行
IP 伪造: X-Forwarded-For: 127.0.0.1 绕过 IP 白名单
Session 固定: 预设 Session ID 给受害者
```

## 流程绕过通用方法

```
1. 绘制完整业务流程图
2. 识别每个环节的校验点
3. 问: 如果跳过这一步直接请求下一步，后端会怎样？
4. 问: 如果重放这一步的请求，会执行两次吗？
5. 问: 如果修改这一步的参数为非法值，后端校验了吗？
```

## PHP 弱类型专项

```php
// 认证绕过
if ($token == $stored_token)  // 0e 开头 → 科学计数法相等
if (in_array($role, [1,2,3]))  // "1admin" → 1 → 通过
if (strpos($haystack, $needle))  // 位置 0 → false → 绕过

// 必须检查:
// 1. 所有 == 比较是否应该用 ===
// 2. in_array 第三参数是否为 true
// 3. strpos 是否用 !== false
// 4. md5/sha1 比较是否用 hash_equals
// 5. switch 是否依赖松散比较
```

## Mass Assignment

```
检测: request->all() / $_POST 直接传入 ORM create/update
危险字段: role, is_admin, status, price, owner_id, balance, verified
框架保护: Laravel $fillable/$guarded | Rails strong_parameters | Django forms

绕过: 即使有 $fillable，如果嵌套关联可写:
POST /profile  {"user": {"name": "x", "role": "admin"}}
```
