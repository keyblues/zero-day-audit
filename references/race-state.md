# 竞态条件与状态机攻击

> 并发窗口是 AI 最难自动发现的漏洞类型。
> 核心：每个 read-modify-write 序列和 multi-step 流程都是潜在竞态点。

## 1. Read-Modify-Write 非原子操作

### 经典模式
```java
// 余额扣减：SELECT → 判断 → UPDATE 之间有窗口
int balance = getBalance(userId);       // READ
if (balance >= amount) {                // CHECK
    setBalance(userId, balance - amount); // WRITE ← 并发时两个线程都通过 CHECK
}
```

```python
# Redis 非原子
balance = redis.get(f'balance:{uid}')   # READ
if int(balance) >= amount:              # CHECK
    redis.set(f'balance:{uid}', int(balance) - amount)  # WRITE ← 竞态

# Django ORM
user = User.objects.get(id=uid)         # SELECT
user.credits -= cost                    # 内存修改
user.save()                             # UPDATE ← 丢失更新
```

```go
// Go map 并发读写 → 直接 crash (不是数据竞争，是 fatal error)
count := counterMap[key]    // READ
counterMap[key] = count + 1 // WRITE ← 并发 panic
```

### 安全替代
```java
// 数据库原子 UPDATE（条件在 SQL 中）
@Query("UPDATE User u SET u.balance = u.balance - :amt WHERE u.id = :id AND u.balance >= :amt")
int deduct(@Param("id") Long id, @Param("amt") int amt);
// 返回 0 = 余额不足，返回 1 = 成功

// 乐观锁
@Version private Long version;
// UPDATE ... WHERE version = :oldVersion → 失败则重试

// 悲观锁
@Lock(LockModeType.PESSIMISTIC_WRITE)  // SELECT FOR UPDATE
```

```python
# Django F() 表达式（数据库层原子）
User.objects.filter(id=uid).update(credits=F('credits') - cost)

# Redis 原子操作
redis.decrby(f'balance:{uid}', amount)  # 单命令原子
# 复杂逻辑用 Lua 脚本
```

## 2. Check-Then-Act 间隙

```java
// 优惠券使用
if (couponService.isValid(code)) {    // CHECK
    applyDiscount(code);               // ACT ← 间隙：另一线程也通过 CHECK
    couponService.markUsed(code);      // 标记已用 ← 太晚了
}

// 库存扣减
if (inventory.getStock(pid) > 0) {    // CHECK
    createOrder(pid);                  // ACT ← 超卖
    inventory.decrementStock(pid);
}

// 幂等键竞态
if (!processedKeys.contains(key)) {   // CHECK (Redis EXISTS)
    processPayment();                  // ACT ← 两个请求同时通过
    processedKeys.add(key);            // SET ← 太晚
}
// 安全: SETNX (SET if Not eXists) 原子占位
```

## 3. 幂等性缺陷

```
关键问题: 同一操作执行两次会怎样？

支付回调重复:
  支付网关超时重试 → 同一 transaction_id 回调两次 → 重复入账
  安全: 唯一约束 (transaction_id UNIQUE) + 先占位再处理

Token/OTP 重放:
  验证码验证后未立即失效 → 并发请求都通过验证
  安全: 验证和失效在同一事务中 (DELETE ... RETURNING)

注册/创建重复:
  并发注册同一用户名 → 两个都通过唯一性检查 → 重复记录
  安全: 数据库 UNIQUE 约束 (不依赖应用层检查)
```

### 幂等键设计
```
作用域: {idempotency-key}:{user-id}:{operation}
存储: 数据库 (不是纯缓存，缓存会过期)
TTL: 金融操作 24h+
时机: 在副作用发生之前占位
```

## 4. 状态机攻击

```
订单状态: CREATED → PAID → SHIPPED → COMPLETED
                                      ↘ CANCELLED → REFUNDED

攻击:
- 跳过状态: 直接请求 /order/123/ship (未支付就发货)
- 回滚状态: 已取消的订单重新请求支付
- 并发状态迁移: 同时请求取消和发货 → 两个都成功
- 终态不终: COMPLETED 后仍可修改

检测:
- 每次状态变更是否校验当前状态？
- 状态迁移是否在同一事务中 (CAS: UPDATE ... WHERE status = 'PAID')？
- 终态是否真的不可变？
```

## 5. 分布式锁陷阱

```
Redis Redlock 的问题:
- 时钟漂移 → 锁提前过期 → 两个持有者
- GC 暂停 → 锁过期但持有者不知道
- 网络分区 → 少数派继续服务

安全实践:
- 单节点 Redis + 合理过期 + watchdog 续期
- 数据库行锁 (SELECT FOR UPDATE) 更可靠
- fencing token: 每次获取锁带递增 token，下游拒绝旧 token
```

## 6. 检测清单

### 高危场景（必查）
```
□ 金融操作（支付/退款/转账/余额）
□ 库存/配额/限额管理
□ 单次使用 Token/OTP/优惠券
□ 座位/资源预约
□ 角色/权限变更
□ 文件上传最终确认
□ 后台任务状态迁移
□ 消息队列消费（重复消费）
```

### 框架指标
```
Spring/JPA: 缺少 @Version | @Transactional 无隔离级别 | 无 @Lock(PESSIMISTIC_WRITE)
Django: .save() 无 .select_for_update() | 更新无 F() | 缺 unique=True
Go: map 无 sync.Mutex | 文件操作无 flock | DB 无 FOR UPDATE
Node.js: 异步操作无锁 | MongoDB 无 $inc/原子操作 | 缓存无原子原语
```

### 最小 PoC
```bash
# 并发扣款
seq 1 50 | xargs -I{} -P50 curl -s "https://target/purchase?item=1&qty=1"

# HTTP/2 并发（更精确的时序）
h2load -n100 -c20 https://target/checkout

# 观察: 余额是否为负 / 库存是否超卖 / 优惠券是否重复使用
```

## 7. 误报排除

```
以下通常不是竞态:
- 纯读操作（无状态变更）
- 真正幂等的操作（有唯一约束/幂等键）
- SERIALIZABLE 隔离级别的事务
- 有 UNIQUE 约束的创建操作（数据库层兜底）
- 单实例部署 + 正确的内存锁（但需标注此假设）
```
