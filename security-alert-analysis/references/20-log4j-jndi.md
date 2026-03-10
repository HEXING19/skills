# Log4j/JNDI 注入告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **Java 应用**：是否使用 Java 技术栈
- **Log4j 版本**：是否使用 Log4j 2.x（受 CVE-2021-44228 影响：2.0-beta9 ~ 2.14.1）
- **日志记录点**：用户可控数据是否被 Log4j 记录（User-Agent、Referer、表单字段等）

### 匹配判定
| 载荷特征 | 目标环境 | 判定 |
|----------|---------|------|
| `${jndi:ldap://...}` | Java + Log4j 2.x 受影响版本 | ✅ 高危匹配 |
| `${jndi:rmi://...}` | Java + Log4j 2.x 受影响版本 | ✅ 高危匹配 |
| `${jndi:dns://...}` | Java + Log4j 2.x（可用于验证漏洞） | ✅ 匹配 |
| Log4j 载荷 → 非 Java 应用 | 不匹配 | ❌ 无效攻击 |
| Log4j 载荷 → 已升级到 2.17+ | 不匹配 | ❌ 已修复 |

---

## D2 - 流量载荷分析

### 关键特征

| 特征 | 攻击意图 |
|------|---------|
| `${jndi:ldap://<IP>/<path>}` | JNDI LDAP 注入，远程加载恶意类（RCE） |
| `${jndi:rmi://<IP>/<path>}` | JNDI RMI 注入 |
| `${jndi:dns://<domain>}` | DNS 外带探测漏洞是否存在 |
| `${${lower:j}ndi:...}` | 使用 lookup 嵌套绕过 WAF |
| `${${::-j}${::-n}${::-d}${::-i}:...}` | 字符拆分绕过 |
| `${${env:BARFOO:-j}ndi:...}` | 环境变量默认值绕过 |
| `${jndi:ldap://.../${env:AWS_ACCESS_KEY_ID}}` | 通过 JNDI 外带环境变量 |
| `${${upper:j}ndi:...}` | 大小写转换绕过 |
| URL 编码的 `%24%7Bjndi` | URL 编码绕过 |

### 注入位置（用户可控的日志记录点）
- **User-Agent**：`User-Agent: ${jndi:ldap://...}`
- **Referer**：`Referer: ${jndi:ldap://...}`
- **X-Forwarded-For**：`X-Forwarded-For: ${jndi:ldap://...}`
- **URL 参数**：`?id=${jndi:ldap://...}`
- **POST Body**：表单字段 / JSON 字段
- **Cookie**：`Cookie: session=${jndi:ldap://...}`
- **其他 HTTP 头**：`Accept-Language`、`Authorization` 等

---

## D3 - 响应特征分析

### 攻击成功特征
| 指标 | 表现 |
|------|------|
| DNS 外带 | 目标向攻击者 DNS/DNSLog 发起解析请求 |
| LDAP/RMI 外联 | 目标主动连接攻击者 LDAP/RMI 服务器 |
| 远程类加载 | 目标下载并执行攻击者提供的 Java 类文件 |
| 命令执行 | 恶意类中的代码被执行（反弹 Shell / 下载挖矿程序） |

### 攻击失败特征
| 指标 | 表现 |
|------|------|
| 无外联 | 目标未发起 LDAP/DNS 请求（已升级/已修复） |
| 异常日志 | 应用日志中出现 JNDI lookup 报错 |
| JDK 版本保护 | JDK ≥ 8u191 默认禁用远程类加载 |

### WAF 拦截特征
| 指标 | 表现 |
|------|------|
| 状态码 | `403 Forbidden` |
| 请求被阻断 | WAF 规则匹配 `${jndi` 模式 |

> **核心判定**：目标主机发起了到外部 LDAP/DNS 的连接 → **确认 Log4j 漏洞被利用**。

---

## D4 - 业务误报排除

### 常见误报场景

1. **安全扫描/漏洞验证**
   - 特征：安全团队使用漏洞扫描工具（Nuclei/BurpSuite）检测 Log4j 漏洞
   - 区分：来源 IP 为安全设备，载荷中的 callback 域名为已知安全平台（`*.interact.sh`）

2. **正常日志中包含 `${` 模式**
   - 特征：应用配置或业务数据中正常使用 `${}` 语法（如 Spring 配置）
   - 区分：模式中无 `jndi` 关键字，且在应用配置文件而非 HTTP 请求中

3. **WAF 规则过度匹配**
   - 特征：正常请求中恰好包含 `$` 和 `{` 字符
   - 区分：请求不含完整的 `${jndi:` 模式

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| Log4j 版本 | 检查 `log4j-core-*.jar` 版本 | 版本在 2.0-beta9 ~ 2.14.1 之间 |
| 网络连接 | `netstat -antp` | Java 进程外联到外部 LDAP（389/1389）/RMI（1099）端口 |
| DNS 日志 | DNS 查询日志 | 解析了攻击者控制的域名（dnslog/interact.sh 等） |
| Java 进程 | `ps auxf \| grep java` | Java 进程派生了 bash/sh 子进程 |
| 临时文件 | `ls -la /tmp/` | 远程类加载下载的文件 |
| 应用日志 | 应用日志搜索 `jndi` | JNDI lookup 尝试记录 |
| JDK 版本 | `java -version` | JDK < 8u191 时远程类加载保护较弱 |

---

## D6 - 时空关联分析

### 横向关联
- 同源 IP 是否对多个 Java 应用发送了 JNDI 注入载荷（批量扫描）
- 是否为已知的 Log4Shell 扫描器（大规模互联网扫描）

### 纵向关联
- 目标应用在前后 1 小时内是否出现：
  - 异常 DNS 解析 / LDAP 外联
  - 命令执行告警
  - 反弹 Shell 告警
  - Webshell 落地告警
  - 挖矿进程告警

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D5 发现 LDAP/DNS 外联 + Java 进程派生 Shell | **真告警 - 已失陷** |
| D2 载荷含 JNDI + D5 Log4j 版本受影响 + DNS 外带成功 | **真告警 - 漏洞已触发** |
| D2 载荷含 JNDI + Log4j 已升级/JDK 版本保护 | **真告警 - 攻击尝试（已修复）** |
| D2 载荷含 JNDI + 目标非 Java 应用 | **误报 - 无效攻击** |
| D4 确认为安全扫描 | **误报 - 关闭** |
