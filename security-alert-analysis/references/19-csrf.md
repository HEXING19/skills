# CSRF 跨站请求伪造告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **Web 框架**：是否内置 CSRF Token 机制（Django/Rails/Spring Security 多已内置）
- **认证方式**：Cookie-based Session（CSRF 的前提）vs Token-based（JWT 不受 CSRF 影响）
- **敏感操作**：是否有状态修改操作（转账、密码修改、权限变更）

### 匹配判定
| 告警特征 | 目标环境 | 判定 |
|----------|---------|------|
| 缺少 CSRF Token 的状态修改请求 | Cookie session + 无 CSRF 保护 | ✅ 匹配 |
| Referer 为外部域名的敏感操作 | 未校验 Referer/Origin | ✅ 匹配 |
| Token-based API（JWT in Header） | 不受 CSRF 影响 | ❌ 无效攻击 |
| 框架已启用 CSRF 防护 | 已有保护 | ⚠️ 低危（需确认是否被绕过） |

---

## D2 - 流量载荷分析

### 关键特征

| 特征 | 攻击意图 |
|------|---------|
| POST 请求中缺少 CSRF Token | 绕过或无 Token 保护的请求 |
| Referer 头为外部域名 | 从恶意页面发起的跨站请求 |
| Origin 头与目标不匹配 | 跨域请求 |
| 敏感操作参数（`password=`、`amount=`、`role=`） | 修改密码/转账/提权等操作 |
| `Content-Type: text/plain`（绕过 CORS preflight） | 简单请求绕过 CORS |
| 自动提交的隐藏表单 | 诱导用户触发 CSRF |

### 攻击场景
- 恶意页面自动提交表单到目标站点
- 恶意邮件中嵌入图片标签触发 GET CSRF
- XSS + CSRF 组合攻击

---

## D3 - 响应特征分析

### 攻击成功特征
| 指标 | 表现 |
|------|------|
| 状态码 | `200`/`302`（操作成功执行） |
| 响应内容 | 返回操作成功信息（`password changed`、`transfer success`） |
| 数据变更 | 数据库中用户密码/邮箱/权限被修改 |

### 攻击失败特征
| 指标 | 表现 |
|------|------|
| 状态码 | `403 Forbidden` |
| 响应内容 | `CSRF token missing or incorrect` |
| 响应内容 | `invalid referer` / `origin not allowed` |

---

## D4 - 业务误报排除

### 常见误报场景

1. **第三方集成/SSO 回调**
   - 特征：OAuth/SSO 回调请求中 Referer 为第三方域名
   - 区分：回调 URL 为已配置的合法回调地址，请求携带合法 state 参数

2. **API 工具/Postman 测试**
   - 特征：开发人员使用 API 工具发送请求时未携带 CSRF Token
   - 区分：来源 IP 为开发网段，时间在工作时段

3. **移动端 App 请求**
   - 特征：原生 App 请求无 Referer/Origin 头
   - 区分：请求携带有效的 App Token / API Key

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| Web 日志 | `access.log` 中搜索敏感操作 URL | 来自外部 Referer 的状态修改请求 |
| 数据变更 | 数据库审计日志 | 用户信息被修改但用户本人未操作 |
| 用户反馈 | 客服/用户投诉 | 用户报告账户设置被篡改 |
| CSRF 配置 | 应用框架 CSRF 配置文件 | CSRF 保护是否正确配置 |
| Session 日志 | 应用 Session 日志 | 操作 Session 与用户正常 Session 的 IP/UA 不一致 |

---

## D6 - 时空关联分析

### 横向关联
- 是否有多个用户在短时间内发生相同的异常操作（批量 CSRF 攻击）
- 恶意 Referer 域名是否为已知钓鱼站点

### 纵向关联
- 目标用户在前后时间内是否出现：
  - 收到钓鱼邮件/消息的记录
  - XSS 攻击告警（XSS 为 CSRF 的投递载体）
  - 账户异常登录告警（CSRF 修改密码后的异常登录）

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D3 操作成功 + 外部 Referer + 用户未发起操作 | **真告警 - CSRF 利用成功** |
| 多用户同时受影响 + 同一恶意 Referer | **真告警 - 批量 CSRF 攻击** |
| D3 被 CSRF Token 拒绝 | **真告警 - 已防护** |
| D4 确认为合法第三方回调/API 测试 | **误报 - 关闭** |
