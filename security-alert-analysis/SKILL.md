---
name: security-alert-analysis
description: 安全告警研判 Skill 库——覆盖 20 类常见安全告警（SQL注入、XSS、暴力破解、命令注入、文件上传、目录遍历、反序列化、SSRF、XXE、挖矿木马、Webshell、反弹Shell、提权、横向移动、DNS隧道、DDoS、敏感信息泄露、未授权访问、CSRF、Log4j/JNDI注入），基于 6D 研判框架指导初级安全工程师完成告警分析与定性。当需要对安全告警进行分析研判、区分真假告警、排除误报时使用此 Skill。
---

# 安全告警研判 Skill 库

## 概述

为初级安全工程师提供实战化告警研判指南，覆盖 20 类最常见安全告警。每条 Skill 遵循 **6D 研判框架**，确保分析过程系统化、可操作。

## 6D 研判框架

| 维度 | 名称 | 核心目标 |
|------|------|---------|
| D1 | 环境匹配度 | 攻击载荷是否与目标技术栈匹配，不匹配则为无效攻击 |
| D2 | 流量载荷分析 | 识别 Payload 中的关键攻击特征与意图 |
| D3 | 响应特征分析 | 从响应判断攻击成功/失败/被拦截（**定性核心**） |
| D4 | 业务误报排除 | 排除正常业务行为的误报（3 个典型场景） |
| D5 | 主机侧联动校验 | 主机日志交叉验证攻击结果（具体命令/路径） |
| D6 | 时空关联分析 | 横向/纵向关联 + 判定权重定性 |

## 研判工作流

```
收到告警 → 识别告警类型 → 打开对应 reference 文件 → 按 D1→D6 逐步研判 → 综合定性
```

**定性标准：**
- **真告警**：D3 响应确认成功 或 D5 主机侧有入侵痕迹 或 D6 多维关联命中
- **疑似告警**：D1 匹配 + D2 载荷危险 但 D3/D5 无法确认
- **误报**：D1 不匹配 或 D4 确认为业务行为
- **待观察**：信息不足，需持续监控

> 单一维度无法定性时，务必完成 D6（时空关联分析）再做最终判断。

## 告警类型速查

收到告警后，按类型查找对应文件，逐步执行 D1→D6 研判。

### Web 攻击
- [SQL 注入](references/01-sql-injection.md)
- [XSS 跨站脚本攻击](references/02-xss.md)
- [命令注入](references/04-command-injection.md)
- [文件上传攻击](references/05-file-upload.md)
- [目录遍历/路径穿越](references/06-directory-traversal.md)
- [SSRF 服务端请求伪造](references/08-ssrf.md)
- [XXE XML 外部实体注入](references/09-xxe.md)
- [CSRF 跨站请求伪造](references/19-csrf.md)
- [Log4j/JNDI 注入](references/20-log4j-jndi.md)

### 认证攻击
- [暴力破解](references/03-brute-force.md)
- [未授权访问](references/18-unauthorized-access.md)

### 后渗透
- [Webshell 检测](references/11-webshell.md)
- [反弹 Shell](references/12-reverse-shell.md)
- [提权攻击](references/13-privilege-escalation.md)
- [横向移动](references/14-lateral-movement.md)

### 恶意软件
- [挖矿木马](references/10-cryptomining.md)

### 网络攻击
- [DDoS 攻击](references/16-ddos.md)
- [DNS 隧道](references/15-dns-tunnel.md)

### 数据安全
- [敏感信息泄露](references/17-sensitive-data-leak.md)
- [反序列化攻击](references/07-deserialization.md)
