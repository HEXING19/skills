# XSS 跨站脚本攻击告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **前端框架**：是否使用 React/Vue/Angular（自动转义 XSS）
- **后端渲染**：是否为服务端模板渲染（JSP/Thymeleaf/Jinja2/PHP）
- **WAF/CSP**：是否配置 Content-Security-Policy 头

### 匹配判定
| 载荷特征 | 目标环境 | 判定 |
|----------|---------|------|
| `<script>alert(1)</script>` | 无 CSP 的服务端渲染页面 | ✅ 匹配 |
| DOM 型载荷（`document.location`） | 前端 SPA 应用 | ✅ 匹配 |
| `<img onerror=...>` | 允许用户输入 HTML 的页面 | ✅ 匹配 |
| JS 载荷 → 纯 API 接口（无页面渲染） | 不匹配 | ❌ 无效攻击 |

---

## D2 - 流量载荷分析

### 关键特征

| 特征 | 攻击意图 |
|------|---------|
| `<script>` / `</script>` | 直接注入 JS 脚本执行 |
| `onerror=` / `onload=` / `onmouseover=` | 事件处理器触发 JS |
| `javascript:` | 伪协议执行 JS |
| `document.cookie` | 窃取用户 Cookie |
| `document.location` / `window.location` | 页面重定向到钓鱼站 |
| `<iframe src=...>` | 嵌入恶意页面 |
| `<svg onload=...>` | SVG 标签绕过过滤 |
| `eval()` / `String.fromCharCode()` | 编码绕过检测 |
| `%3Cscript%3E` / `&#x3C;script&#x3E;` | URL/HTML 编码绕过 |
| `fetch()` / `XMLHttpRequest` | 外发敏感数据 |

### XSS 类型判定
- **反射型**：载荷出现在 URL 参数中，响应中直接回显
- **存储型**：载荷通过 POST 提交（评论/留言），后续访问触发
- **DOM 型**：载荷在客户端 JS 中处理，不经过服务端

---

## D3 - 响应特征分析

### 攻击成功特征
| 指标 | 表现 |
|------|------|
| 状态码 | `200 OK` |
| 响应内容 | 载荷被 **原样回显** 在 HTML 中（未转义） |
| Content-Type | `text/html`（非 `application/json`） |
| 无 CSP 头 | 响应头中无 `Content-Security-Policy` |

### 攻击失败特征
| 指标 | 表现 |
|------|------|
| 响应内容 | 载荷被转义（`&lt;script&gt;`）或被移除 |
| CSP 阻断 | 浏览器报 CSP violation（服务端响应正常但客户端不执行） |

### WAF 拦截特征
| 指标 | 表现 |
|------|------|
| 状态码 | `403 Forbidden` |
| 响应内容 | WAF 拦截页 |

> **核心判定**：载荷在 HTML 响应中原样出现且 Content-Type 为 `text/html` → **高度疑似成功**。

---

## D4 - 业务误报排除

### 常见误报场景

1. **富文本编辑器（CMS/邮件系统）**
   - 特征：用户提交包含 HTML 标签的正常内容（`<b>`、`<img>`、`<a>`）
   - 区分：请求为已知富文本接口，标签不含事件处理器（`on*=`），来源为已认证用户

2. **前端开发者调试/测试**
   - 特征：开发人员在测试环境提交含 JS 代码的请求
   - 区分：来源 IP 为开发网段，目标为测试/预发环境 URL

3. **SEO/广告追踪代码**
   - 特征：市场团队提交含 `<script>` 的 Google Analytics/追踪像素代码
   - 区分：代码来自已知广告平台域名，操作人为已知市场账号

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| Web 日志 | `access.log` 中搜索 `<script` / `onerror` | Request URI 或 Referer 中含 XSS 载荷 |
| 数据库 | 查询用户输入存储表 | 字段中存在未转义的 `<script>` 标签（存储型 XSS） |
| 页面源码 | `curl` 目标页面查看输出 | 用户输入被原样渲染在 HTML 中 |
| Cookie 设置 | 检查 `Set-Cookie` 头 | 敏感 Cookie 未设置 `HttpOnly` 标志 |
| CSP 配置 | 检查 Nginx/Apache 配置 | 未配置或配置宽松的 CSP 策略 |

---

## D6 - 时空关联分析

### 横向关联
- 同源 IP 是否对多个页面参数进行 XSS 探测（批量测试）
- 是否伴随 SQL 注入、目录扫描等其他 Web 攻击

### 纵向关联
- 目标站点是否在近期出现：
  - 用户 Cookie 被盗用的异常登录
  - 钓鱼页面访问记录
  - 异常的跨域请求（CORS）

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D3 载荷原样回显 + 无 CSP + 存储型 | **真告警 - 高危（影响所有访客）** |
| D3 载荷原样回显 + 反射型 | **真告警 - 中危** |
| D2 载荷含 `document.cookie` + 同源 IP 有扫描记录 | **真告警 - 攻击尝试** |
| D3 被 CSP/WAF 拦截 | **真告警 - 已拦截** |
| D4 确认为富文本/开发测试 | **误报 - 关闭** |
