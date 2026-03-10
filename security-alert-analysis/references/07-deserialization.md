# 反序列化攻击告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **语言/框架**：Java（最常见）、PHP、Python、.NET、Ruby
- **中间件**：WebLogic、JBoss、Jenkins、Apache Shiro、Fastjson
- **序列化入口**：RMI、JMX、HTTP Body（`Content-Type: application/x-java-serialized-object`）

### 匹配判定
| 载荷特征 | 目标环境 | 判定 |
|----------|---------|------|
| Java 序列化魔术字节 `aced0005` | 目标为 Java 应用 | ✅ 匹配 |
| CommonsCollections/Gadget 链 | 目标 classpath 含对应库 | ✅ 高危匹配 |
| PHP `O:` 序列化格式 | 目标为 PHP 应用 | ✅ 匹配 |
| Python `pickle` 载荷 | 目标为 Python 应用 | ✅ 匹配 |
| Java 反序列化载荷 → 目标为 PHP | 不匹配 | ❌ 无效攻击 |

---

## D2 - 流量载荷分析

### 关键特征

| 特征 | 攻击意图 |
|------|---------|
| `aced0005`（hex）/ `rO0AB`（Base64） | Java 原生序列化对象标识 |
| `org.apache.commons.collections` | Commons Collections Gadget Chain（RCE） |
| `com.sun.org.apache.xalan` | Xalan Gadget Chain |
| `java.lang.Runtime.exec` | 命令执行 |
| `com.mchange.v2.c3p0` | C3P0 数据源利用 |
| `org.springframework` | Spring 框架反序列化链 |
| Fastjson: `@type` / `com.sun.rowset.JdbcRowSetImpl` | Fastjson 自动类型加载 RCE |
| Shiro: 超长 `rememberMe` Cookie | Shiro 反序列化漏洞利用 |
| PHP: `O:4:"Test":1:{s:4:"data";s:2:"xx";}` | PHP 对象反序列化 |
| `T(java.lang.Runtime).getRuntime().exec()` | SpEL 表达式注入 |

### 传输方式
- **HTTP Body**：POST 请求体中的序列化数据
- **Cookie**：Shiro `rememberMe`、自定义 session 序列化
- **RMI/JNDI**：Java 远程调用协议
- **消息队列**：JMS、RabbitMQ 中的序列化消息

---

## D3 - 响应特征分析

### 攻击成功特征
| 指标 | 表现 |
|------|------|
| 状态码 | `200 OK`（序列化处理完成） |
| 响应延迟 | `Thread.sleep()` 载荷导致延迟 |
| DNS 请求 | 目标向攻击者 DNS 发起解析（JNDI 注入回连） |
| 外联行为 | 目标主动连接攻击者 LDAP/RMI 服务 |

### 攻击失败特征
| 指标 | 表现 |
|------|------|
| 状态码 | `500 Internal Server Error` |
| 响应内容 | `ClassNotFoundException`、`InvalidClassException` |
| 响应内容 | `java.io.StreamCorruptedException` |

### WAF 拦截特征
| 指标 | 表现 |
|------|------|
| 状态码 | `403` |
| 特殊头 | Shiro 响应：`Set-Cookie: rememberMe=deleteMe`（反序列化失败标记） |

---

## D4 - 业务误报排除

### 常见误报场景

1. **Java 应用间正常 RMI 通信**
   - 特征：内部微服务间的序列化数据交换
   - 区分：来源和目标均为内网已知服务 IP，通信端口为已知 RMI 端口

2. **Shiro 正常登录的 rememberMe Cookie**
   - 特征：用户勾选"记住我"后产生的正常 Cookie
   - 区分：Cookie 长度正常（< 500B），来自正常浏览器 UA，登录 IP 为用户常用 IP

3. **消息队列中的正常序列化消息**
   - 特征：微服务通过 MQ 传输的序列化业务对象
   - 区分：消息来源为已知生产者服务，消息格式与业务对象一致

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| 进程列表 | `ps aux \| grep java` | Java 进程派生了 `bash`、`sh`、`cmd` 子进程 |
| 网络连接 | `netstat -antp` | Java 进程外联至攻击者 LDAP/RMI 地址 |
| DNS 日志 | DNS 服务器查询日志 | 目标解析了可疑域名（dnslog 类域名） |
| 文件变更 | `find / -mtime -1 -name "*.class" -o -name "*.jar"` | 新增/修改的 class/jar 文件 |
| 应用日志 | Tomcat/WebLogic 日志 | 反序列化异常堆栈或命令执行日志 |
| tmp 目录 | `ls -la /tmp/` | 下载的恶意文件或 Payload |

---

## D6 - 时空关联分析

### 横向关联
- 同源 IP 是否对其他 Java 应用发送了反序列化 Payload
- 是否伴随端口扫描（扫描 T3/IIOP/RMI 端口）

### 纵向关联
- 目标应用在前后 1 小时内是否出现：
  - 异常外联（LDAP/RMI 回连）
  - 命令执行告警
  - 反弹 Shell 告警
  - Webshell 落地告警

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D3 响应正常 + D5 发现异常进程/外联 | **真告警 - 已失陷** |
| D2 载荷含已知 Gadget 链 + 靶机存在对应组件 | **真告警 - 高危攻击** |
| D3 报错 ClassNotFound（库不存在） | **真告警 - 攻击尝试（环境不满足）** |
| D4 确认为内部服务通信 | **误报 - 关闭** |
