# 多语言 Sink 速查与证据点系统

> 按语言分类的危险 Sink 速查。
> 每个 Sink 附带证据点要求：确认漏洞必须提供的证据。

## 证据点系统（EVID_*）

每条发现必须逐项提供以下证据（允许状态为"待验证"，但证据引用必须存在）：

| 证据点 | 含义 | 缺失后果 |
|--------|------|----------|
| EVID_SOURCE | 用户输入进入点 (file:line) | 无法证明可控 |
| EVID_PROPAGATION | 传播路径（逐跳） | 无法证明可达 sink |
| EVID_SINK | 危险操作执行点 (file:line) | 无法证明危害 |
| EVID_SANITIZER | 净化措施（有/无/可绕过） | 无法判断是否有效防护 |
| EVID_BRANCH | 到达 sink 的分支条件 | 无法证明可触发 |
| EVID_AUTH | 鉴权状态 | 无法评估攻击门槛 |

**规则**: 缺少任一关键证据 → 只能标记 ⚠️ 待验证，不得标记 ✅ 已确认。

---

## Java Sink

### RCE / 命令执行
```
Runtime.getRuntime().exec(cmd)
ProcessBuilder(cmd).start()
ScriptEngine.eval(expr)
GroovyShell.evaluate(expr)
SpelExpressionParser.parseExpression(expr).getValue()
Ognl.getValue(expr, context)
VelocityEngine / FreeMarker (模板表达式可控)
```

### 反序列化
```
ObjectInputStream.readObject()
XMLDecoder.readObject()
XStream.fromXML(xml)
ObjectMapper (enableDefaultTyping/activateDefaultTyping)
Yaml.load(input)  // SnakeYAML 无 SafeConstructor
JSON.parseObject(input)  // Fastjson AutoType
```

### JNDI
```
InitialContext.lookup(name)
// 间接: DataSource 配置、JMX、RMI Registry
```

### SQL
```
Statement.executeQuery(sql) / .execute(sql)
JdbcTemplate.query(sql) / .update(sql)
entityManager.createQuery(hql) / .createNativeQuery(sql)
MyBatis: ${param}  // 直接替换，非 #{} 参数化
```

### SSRF
```
new URL(url).openConnection()
HttpClient.send(request)
RestTemplate.getForObject(url, ...)
WebClient.create(url).get()
OkHttpClient.newCall(request)
```

### 文件
```
new File(path) / Paths.get(path)
FileInputStream(path) / FileOutputStream(path)
Files.read/write/copy(path)
MultipartFile.transferTo(dest)
```

---

## PHP Sink

### RCE / 命令
```
exec/system/shell_exec/passthru/popen/proc_open/pcntl_exec
反引号 `cmd`
eval/assert/create_function
preg_replace('/pattern/e', ...)  // PHP < 7.0
```

### 反序列化
```
unserialize(data)
phar:// 协议触发 (file_get_contents/is_file/file_exists 等)
```

### SQL
```
mysqli_query / $pdo->query / $pdo->exec
whereRaw / orderByRaw / DB::raw (Laravel)
Doctrine createQuery(expr + var)
```

### 文件
```
include/require/include_once/require_once (路径可控)
file_get_contents/readfile/fopen (路径可控)
move_uploaded_file (上传)
file_put_contents/fwrite (写入)
ZipArchive->extractTo / PharData->extractTo (Zip Slip)
```

### SSRF
```
curl_setopt(CURLOPT_URL) + curl_exec
file_get_contents(url) / fopen(url)
fsockopen / get_headers
```

### 模板/表达式
```
Twig: render(userControlledTemplate)
Blade: {!! $unescaped !!}
Smarty: {php} 标签
ExpressionLanguage->evaluate/compile
```

---

## Python Sink

### RCE
```
os.system / os.popen
subprocess.call/run/Popen (shell=True 或参数可控)
eval / exec / compile
pickle.loads / yaml.load(无Loader) / jsonpickle.decode
__import__(userInput)
```

### SSTI
```
render_template_string(userInput)  # Flask/Jinja2
Template(userInput).render()       # 模板字符串本身可控
Environment().from_string(userInput)
```

### SQL
```
cursor.execute(sql)  # 字符串拼接
Model.objects.raw(sql) / .extra(where=[...])
text(sql)  # SQLAlchemy
```

### 文件/路径
```
open(userPath) / os.path.join(base, userInput)  # 绝对路径覆盖!
shutil.copy/move/rmtree
send_file / send_from_directory
```

### SSRF
```
requests.get/post(url)
urllib.request.urlopen(url)
httpx.get(url) / aiohttp
```

---

## Go Sink

### 命令
```
exec.Command(name, args...)  // 如果 name 或 args 可控
```

### SQL
```
db.Query(sql) / db.Exec(sql)  // 字符串拼接
fmt.Sprintf("SELECT ... %s", input)
```

### 文件
```
os.Open / os.Create / os.ReadFile / os.WriteFile
filepath.Join(base, userInput)  // 不防穿越!
ioutil.ReadFile
```

### SSRF
```
http.Get(url) / http.Post(url, ...)
http.NewRequest(method, url, body)
```

### 模板
```
template.HTML(unescaped)  // 绕过自动转义
template.JS(unescaped)
```

---

## JavaScript/Node.js Sink

### RCE
```
child_process.exec(cmd)  // shell 解释
child_process.execFile(file, args)  // 参数可控也有风险
eval(code) / new Function(code)
vm.runInNewContext(code)  // 沙箱可逃逸
require(userInput)  // 动态模块加载
```

### 原型链污染
```
递归 merge/assign/extend 函数 + 用户可控 JSON
lodash.merge / _.defaultsDeep / Object.assign (浅层安全，深层危险)
JSON.parse → 结果被 merge 到配置对象
```

### SQL/NoSQL
```
connection.query(sql)  // 拼接
knex.raw(sql)
sequelize.query(sql)
// NoSQL: db.find({field: {$ne: ""}})  // operator 注入
// MongoDB: 如果用户输入是对象而非字符串 → {$gt: ""} 绕过
```

### 文件/路径
```
fs.readFile/writeFile(userPath)
path.join(base, userInput)  // 不防穿越!
res.sendFile(userPath)
```

### SSRF
```
axios.get(url) / fetch(url) / http.request(url)
```

---

## C/C++ Sink

### 内存
```
memcpy(dst, src, userLen)  // 长度可控 → 溢出
strcpy/strcat/gets  // 无边界检查
sprintf(buf, fmt, ...)  // 无长度限制
malloc(userSize)  // 整数溢出 → 分配过小
```

### 格式化
```
printf(userInput)  // 格式化字符串
syslog(LOG_INFO, userInput)
snprintf(buf, size, userInput)  // 第三参数是格式串!
```

### 命令
```
system(cmd) / popen(cmd)
execve(path, args, env)
```

---

## 通用检测命令

```bash
# 一键扫描所有语言高危 Sink
grep -rn "exec\|eval\|system\|Runtime\|ProcessBuilder\|subprocess\|os\.system\|child_process\|unserialize\|readObject\|pickle\|yaml\.load\|deserializ" -r src/ --include="*.java" --include="*.py" --include="*.php" --include="*.js" --include="*.ts" --include="*.go" --include="*.c" --include="*.cpp"

# SQL 拼接
grep -rn '\${\|+ .*request\|+ .*param\|\.format\|Sprintf.*SELECT\|f".*SELECT' -r src/

# 文件操作
grep -rn "new File\|open(\|fopen\|readFile\|writeFile\|include\|require\|os\.Open\|Paths\.get" -r src/

# SSRF
grep -rn "curl\|requests\.\|http\.Get\|fetch(\|axios\|urllib\|HttpClient\|RestTemplate" -r src/

# 反序列化
grep -rn "readObject\|unserialize\|pickle\|yaml\.load\|JSON\.parse.*type\|XStream\|ObjectMapper.*Default" -r src/
```
