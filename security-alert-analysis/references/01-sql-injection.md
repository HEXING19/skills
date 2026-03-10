# SQL 注入告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **数据库类型**：MySQL / Oracle / MSSQL / PostgreSQL / SQLite
- **Web 技术栈**：PHP+MySQL、Java+Oracle、.NET+MSSQL、Python+PostgreSQL
- **框架/ORM**：是否使用 ORM（Hibernate/MyBatis/SQLAlchemy），ORM 通常有参数化查询保护

### 匹配判定
| 载荷特征 | 目标环境 | 判定 |
|----------|---------|------|
| `SLEEP(5)` / `BENCHMARK()` | 目标为 MySQL | ✅ 匹配 |
| `WAITFOR DELAY` | 目标为 MSSQL | ✅ 匹配 |
| `UTL_HTTP` / `DBMS_PIPE` | 目标为 Oracle | ✅ 匹配 |
| `pg_sleep()` | 目标为 PostgreSQL | ✅ 匹配 |
| MySQL 语法载荷 → 目标为 MSSQL | 不匹配 | ❌ 无效攻击 |

> **快速过滤**：载荷中的数据库函数与目标数据库类型不一致 → 判定为无效攻击/扫描器通扫。

---

## D2 - 流量载荷分析

### 关键特征字符

| 特征 | 攻击意图 |
|------|---------|
| `' OR 1=1--` | 万能密码登录，绕过身份认证 |
| `UNION SELECT` | 联合查询，窃取其他表数据 |
| `SLEEP()` / `BENCHMARK()` | 时间盲注，通过延迟判断条件真假 |
| `AND 1=1` / `AND 1=2` | 布尔盲注探测 |
| `LOAD_FILE()` / `INTO OUTFILE` | 文件读取/写入，尝试读取系统文件或写入 Webshell |
| `CONCAT()` / `GROUP_CONCAT()` | 数据拼接回显 |
| `information_schema` | 获取数据库元信息（表名/列名） |
| `0x` / `CHAR()` | 十六进制/字符编码绕过 WAF |
| `/*!50000*/` | MySQL 版本注释绕过 |
| `%27` / `%23` / `%2d%2d` | URL 编码的 `'`、`#`、`--`，绕过前端/WAF 过滤 |

### 注入位置排查
- **GET 参数**：`?id=1' OR 1=1--`
- **POST Body**：表单字段、JSON 字段
- **Cookie**：`Cookie: session=xxx' AND 1=1--`
- **HTTP Header**：`X-Forwarded-For`、`Referer`、`User-Agent`

---

## D3 - 响应特征分析

### 攻击成功特征
| 指标 | 表现 |
|------|------|
| 状态码 | `200 OK`（正常返回数据） |
| 响应长度 | 明显大于正常响应（UNION 查询返回了额外数据） |
| 响应内容 | 出现数据库表名、列名、敏感数据（用户名/密码哈希） |
| 时间盲注 | 响应时间显著延长（如正常 200ms → 5200ms） |

### 攻击失败特征
| 指标 | 表现 |
|------|------|
| 状态码 | `500 Internal Server Error` |
| 响应内容 | 数据库报错信息（`You have an error in your SQL syntax`） |
| 响应长度 | 与正常请求一致或更短 |

### WAF 拦截特征
| 指标 | 表现 |
|------|------|
| 状态码 | `403 Forbidden` / `406 Not Acceptable` |
| 响应内容 | WAF 拦截页面（含安全厂商标识） |
| 响应头 | 出现 `X-WAF-*` 类头部 |

> **核心判定**：响应中出现非页面正常内容的数据库信息 → **高度疑似成功注入**。

---

## D4 - 业务误报排除

### 常见误报场景

1. **后台管理系统的高级搜索**
   - 特征：管理员使用包含 SQL 关键字的搜索条件（如产品名含 `SELECT`、`Union`）
   - 区分：请求来源为内网 IP + 管理后台 URL（`/admin/`、`/manage/`），操作时间在工作时段

2. **CMS/论坛内容包含代码片段**
   - 特征：用户发布技术文章，内容包含 SQL 语句示例
   - 区分：请求为 POST 到内容发布接口（`/api/posts`、`/comment`），载荷在正文字段而非参数字段

3. **BI 报表/数据导出功能**
   - 特征：报表系统拼接 SQL 查询用于数据导出
   - 区分：请求 URL 含 `/report/`、`/export/`，来源为内部系统 IP，请求频率规律

### 区分建议
- 查看 **请求来源 IP** 是否为内网已知系统
- 检查 **URL 路径** 是否为已知业务接口
- 确认 **User-Agent** 是否为浏览器/已知工具

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| Web 日志 | `/var/log/nginx/access.log` 或 Apache 日志 | 大量含 SQL 关键字的请求，状态码 200 |
| 数据库日志 | MySQL: `general_log`; MSSQL: SQL Profiler | 非预期的 `UNION SELECT`、`INTO OUTFILE` 语句 |
| 新增文件 | `find /var/www -name "*.php" -mtime -1` | 被写入的 Webshell 文件 |
| 数据库账户 | `SELECT user,host FROM mysql.user;` | 新增未知数据库用户 |
| 敏感数据 | 检查是否有大量数据被查询/导出 | 查询日志中大量 `SELECT * FROM users` |
| 外联行为 | `netstat -antp` | 数据库进程存在异常外联 |

---

## D6 - 时空关联分析

### 横向关联
- 同源 IP 是否在 **同一时段** 对其他 Web 服务发送了类似 SQL 注入探测
- 是否伴随 **目录扫描**（大量 404 请求）或 **漏扫行为**（Nmap/Nessus 特征 UA）

### 纵向关联
- 目标 IP 在前后 1 小时内是否触发以下告警：
  - Webshell 上传/访问
  - 异常文件创建告警
  - 反弹 Shell 告警
  - 数据库异常查询告警

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D3 确认攻击成功 + D5 发现入侵痕迹 | **真告警 - 已失陷** |
| D2 载荷危险 + 同源 IP 有扫描记录 | **真告警 - 攻击尝试** |
| D2 载荷危险 + D3 被 WAF 拦截 | **真告警 - 已拦截** |
| 单条告警 + D4 无法排除 + 无关联告警 | **疑似 - 持续观察** |
| D1 环境不匹配 或 D4 确认误报 | **误报 - 关闭** |
