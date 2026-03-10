# 未授权访问告警研判 Skill

## D1 - 环境匹配度

### 需确认项
- **暴露服务**：Redis / MongoDB / Elasticsearch / Hadoop / Kubernetes API / Docker API
- **认证配置**：是否启用了认证机制
- **网络限制**：服务是否仅内网可达

### 匹配判定
| 告警特征 | 目标环境 | 判定 |
|----------|---------|------|
| Redis 无密码访问（6379） | Redis 无认证 + 对外开放 | ✅ 高危匹配 |
| MongoDB 无认证（27017） | MongoDB 未启用 auth | ✅ 高危匹配 |
| Elasticsearch 无认证（9200） | ES 未配置 X-Pack | ✅ 匹配 |
| K8s API 匿名访问（6443/8443） | K8s API 允许匿名 | ✅ 高危匹配 |
| Docker Remote API（2375） | Docker API 无 TLS | ✅ 高危匹配 |
| 内网才可达的服务被内网扫描 | 风险较低 | ⚠️ 需结合来源判断 |

---

## D2 - 流量载荷分析

### 关键特征

| 特征 | 攻击意图 |
|------|---------|
| Redis: `INFO` / `CONFIG SET` / `SLAVEOF` | Redis 信息收集 / 写 Webshell / 主从复制 RCE |
| Redis: `SET xxx "\n\n*/1 * * * * bash -i...` | 通过 Redis 写入 Crontab |
| MongoDB: 连接后直接 `show dbs` | 数据库枚举 |
| ES: `GET /_cat/indices` / `GET /_search` | 索引枚举 / 数据查询 |
| K8s: `GET /api/v1/pods` / `POST /api/v1/namespaces/*/pods` | Pod 列举 / 容器创建 |
| Docker: `GET /containers/json` / `POST /containers/create` | 容器列举 / 创建恶意容器 |
| Hadoop: `PUT /ws/v1/cluster/apps/new-application` | 提交恶意 YARN 应用 |

---

## D3 - 响应特征分析

### 未授权访问成功
| 指标 | 表现 |
|------|------|
| 状态码 | `200 OK`（无需认证直接返回数据） |
| 响应内容 | 返回服务信息、数据库列表、索引列表 |
| 认证头 | 请求中无 `Authorization` / Token 但仍返回成功 |

### 未授权访问被拒
| 指标 | 表现 |
|------|------|
| 状态码 | `401 Unauthorized` / `403 Forbidden` |
| 响应内容 | `authentication required` / `NOAUTH` |
| Redis | `(error) NOAUTH Authentication required.` |

---

## D4 - 业务误报排除

### 常见误报场景

1. **内部微服务间的正常调用**
   - 特征：微服务间通过内网访问 Redis/ES 集群（信任内网）
   - 区分：来源和目标均为已知微服务 IP，访问模式符合业务逻辑

2. **运维日常巡检**
   - 特征：运维使用 `redis-cli` / `mongo shell` 连接检查服务状态
   - 区分：来源为运维跳板机 IP，操作时间在巡检时段

3. **监控采集 Agent**
   - 特征：Prometheus/Zabbix Agent 采集 Redis/ES 监控指标
   - 区分：来源 IP 为监控服务器，访问路径为监控接口

---

## D5 - 主机侧联动校验

### 必查项目

| 检查点 | 命令/位置 | 异常表现 |
|--------|----------|---------|
| Redis 状态 | `redis-cli INFO clients` | 来自未知 IP 的连接 |
| Redis 持久化 | `redis-cli CONFIG GET dir/dbfilename` | dir/dbfilename 被修改（写文件攻击） |
| Crontab | `crontab -l` | 通过 Redis 写入的恶意定时任务 |
| SSH 密钥 | `cat ~/.ssh/authorized_keys` | 通过 Redis 写入的非授权公钥 |
| 数据库 | 检查数据完整性 | MongoDB 数据库被清空并留下勒索信息 |
| 容器 | `docker ps` | 通过 Docker API 创建的恶意容器 |
| K8s | `kubectl get pods --all-namespaces` | 未知的 Pod/容器运行中 |

---

## D6 - 时空关联分析

### 横向关联
- 同源 IP 是否扫描多台主机的同类端口（批量探测）
- 是否有 ZoomEye/Shodan/Censys 的扫描器特征

### 纵向关联
- 目标服务在前后 1 小时内是否出现：
  - Redis 写文件告警（Webshell/SSH Key/Crontab）
  - 反弹 Shell / 挖矿告警（Redis RCE 后续利用）
  - 数据库勒索告警（MongoDB 被清空）
  - 容器逃逸告警（Docker/K8s 被利用）

### 判定权重

| 关联组合 | 定性 |
|---------|------|
| D3 无认证访问成功 + D5 发现数据泄露/篡改 | **真告警 - 已失陷** |
| D3 无认证 + Redis config 被修改 + D5 有 Crontab/SSH Key | **真告警 - 已被利用写入后门** |
| D3 无认证 + 来源为外网 IP + 无后续利用 | **真告警 - 服务暴露（需加固）** |
| D4 确认为内部业务调用 | **误报 - 关闭（但需评估是否启用认证）** |
