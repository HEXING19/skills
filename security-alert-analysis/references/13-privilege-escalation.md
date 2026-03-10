# 提权攻击告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **操作系统**：Linux 内核版本 / Windows 版本及补丁级别
- **当前权限**：攻击者当前拥有的用户权限（www-data/普通用户）
- **安全配置**：SUID 文件、sudo 配置、UAC 状态

### 匹配判定
| 载荷特征 | 目标环境 | 判定 |
|----------|---------|------|
| Linux 内核漏洞利用（DirtyPipe/DirtyCow） | 目标内核版本在受影响范围 | ✅ 高危匹配 |
| SUID 提权（`find / -perm -4000`） | Linux 系统 | ✅ 匹配 |
| sudo 漏洞利用（CVE-2021-3156） | 受影响的 sudo 版本 | ✅ 匹配 |
| Windows PrintNightmare | 未补丁的 Windows | ✅ 匹配 |
| Linux 提权载荷 → Windows 目标 | 不匹配 | ❌ 无效攻击 |

---

## D2 - 流量载荷分析

### 关键特征

| 特征 | 攻击意图 |
|------|---------|
| `find / -perm -4000 -type f` | SUID 文件枚举 |
| `sudo -l` | 查看 sudo 权限 |
| `cat /etc/sudoers` | 读取 sudo 配置 |
| `getcap -r /` | 查找 capabilities 特权 |
| `uname -a` / `cat /proc/version` | 内核版本侦察（匹配漏洞利用） |
| `gcc` / `wget` + 编译执行 | 下载编译内核利用 EXP |
| `python -c 'import pty;pty.spawn("/bin/bash")'` | 获取交互式终端（提权前置） |
| Windows: `whoami /priv` / `systeminfo` | 权限和补丁枚举 |
| Windows: `Invoke-Mimikatz` / `mimikatz.exe` | 凭证提取 |
| `linpeas.sh` / `winpeas.exe` | 自动化提权枚举工具 |

---

## D3 - 响应特征分析

### 提权成功特征
| 指标 | 表现 |
|------|------|
| 用户切换 | 进程 UID 从普通用户变为 `root`(0) 或 SYSTEM |
| 敏感文件访问 | 成功读取 `/etc/shadow`、SAM 数据库 |
| 新增用户 | 创建了新的特权用户 |
| 权限变更 | `sudo` 配置被修改，新增免密 sudo 权限 |

### 提权失败特征
| 指标 | 表现 |
|------|------|
| 错误信息 | `Permission denied`、`Operation not permitted` |
| 漏洞利用失败 | `Exploit failed`、`Segmentation fault` |
| 用户不变 | 操作前后 `whoami` 结果不变 |

---

## D4 - 业务误报排除

### 常见误报场景

1. **运维人员的合法 sudo 操作**
   - 特征：运维人员使用 `sudo` 执行服务重启、配置修改
   - 区分：操作用户为已知运维账号，有对应工单/变更记录

2. **自动化部署工具的特权操作**
   - 特征：Ansible/Chef/Puppet 以 root 身份执行部署任务
   - 区分：来源为已知配置管理服务器，操作在部署窗口内

3. **安全扫描工具的漏洞检测**
   - 特征：漏扫工具（Nessus/OpenVAS）探测提权漏洞
   - 区分：来源 IP 为安全设备，扫描时间在评估窗口内

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| 当前用户 | `who` / `w` | 异常的 root 登录会话 |
| 用户变更 | `grep COMMAND /var/log/auth.log` | 异常的 `su` / `sudo` 记录 |
| 新增用户 | `getent passwd \| tail` | 新增的未知用户（尤其 UID=0） |
| SUID 文件 | `find / -perm -4000 -newer /etc/passwd` | 近期新增的 SUID 文件 |
| sudoers | `visudo -c` / `cat /etc/sudoers.d/*` | 被篡改的 sudo 配置 |
| 内核模块 | `lsmod` | 加载了可疑的内核模块（rootkit） |
| 审计日志 | `ausearch -m execve --uid-all 0` | root 权限执行的可疑命令 |

---

## D6 - 时空关联分析

### 横向关联
- 同一攻击者是否尝试在多台主机上提权
- 提权漏洞 EXP 是否来自同一下载源

### 纵向关联
- 目标主机在提权前后是否出现：
  - **提权前**：Web 漏洞利用 / 反弹 Shell（获取初始权限）
  - **提权后**：横向移动 / 数据窃取 / 后门植入 / 挖矿

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D5 发现 UID 切换 + 新增特权用户 | **真告警 - 已提权** |
| D2 载荷含内核 EXP + D5 发现崩溃/异常 | **真告警 - 提权尝试** |
| 前置反弹 Shell + 提权成功 + 后续横向移动 | **真告警 - 攻击链进行中** |
| D4 确认为运维操作 | **误报 - 关闭** |
