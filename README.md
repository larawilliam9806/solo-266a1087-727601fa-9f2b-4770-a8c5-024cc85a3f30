# Linux 已删日志磁盘回收评估 API

日志文件被 `rm` 后，只要还有进程持有它的 FD **或内存映射（mmap）**，内核就不会释放对应数据块。本服务通过只读扫描容器内的 `/proc/<pid>/fd` 与 `/proc/<pid>/maps`，评估值班员重启指定 PID 后能够回收多少磁盘空间。

- FastAPI + Uvicorn
- `docker compose up --build -d` 一键启动
- 同一容器内启动两个共用同一个“已删除日志”的演示进程
- 不发送信号、不停止进程；评估和复查均为只读 `/proc` 操作
- 按 `st_blocks × 512` 计算实际已分配磁盘块，不使用可能稀疏的逻辑大小
- 以 `(st_dev, st_ino)` 归并文件；同一进程即使有多个 FD、多个映射也只算一名持有者
- 新评估从打开的 FD 发现日志；复查还会追踪原评估里的文件，即使 FD 已全部关闭
- 只有全部持有者（含仅剩映射的进程）都在拟重启 PID 名单中，文件才计入预计释放量
- 名单外持有者会在文件、顶层 `outside_holders` 中列出，即使它只剩内存映射
- 仅关闭 FD、但持有者身份/文件大小/分配块都没变时，原估计不会失效；原文件只剩映射时仍列出查到的持有者
- 复查时检测目标 PID 退出、PID 复用、持有者变化、分配块/占用量变化，并把原评估标记为 `stale`
- 无法完整枚举持有者、无法读取映射或无法核实分配块时返回 `status="unable_to_confirm"` / `confirmable=false`，当前释放量返回空值并说明原因，消息包含“无法确认”

## 快速开始

```bash
docker compose up -d --build
curl -sS http://127.0.0.1:8000/healthz
curl -sS http://127.0.0.1:8000/demo | python -m json.tool
```

`/demo` 会返回：

- 演示挂载点：`/var/log/demo`（compose 命名卷 `demo-logs`）
- 已删除日志路径：`/var/log/demo/shared-deleted.log`
- 两个当前持有者的容器内 PID
- 可直接复制的请求体和 curl 示例

也可以用容器内附带的 `lsof` 独立核对：

```bash
docker compose exec api lsof +L1 | grep -E 'shared-deleted|deleted'
```

## 评估

把 `/demo` 返回的两个 PID 都填入 `restart_pids`：

```bash
curl -sS -X POST http://127.0.0.1:8000/assessments \
  -H 'Content-Type: application/json' \
  -d '{
    "mountpoint": "/var/log/demo",
    "restart_pids": [12, 13]
  }' | python -m json.tool
```

常用别名字段也支持：`mount_point` / `mountPoint` / `path`，`pids` / `target_pids` / `restartPids`。

也可以用 query 参数发起便捷请求：

```bash
curl -sS 'http://127.0.0.1:8000/evaluate?mountpoint=/var/log/demo&restart_pids=12,13'
```

关键字段：

```json
{
  "id": "asmt_...",
  "status": "active",
  "confirmable": true,
  "valid": true,
  "estimated_reclaim_bytes": 67108864,
  "estimated_reclaim_blocks_512": 131072,
  "files": [
    {
      "file_key": "64768:12345",
      "display_path": "/var/log/demo/shared-deleted.log",
      "allocated_bytes": 67108864,
      "allocated_blocks_512": 131072,
      "holder_pids": [12, 13],
      "holders": [
        {"pid": 12, "fd_count": 1, "mapping_count": 0, "has_open_fd": true, "has_mapping": false, "mapping_only": false},
        {"pid": 13, "fd_count": 0, "mapping_count": 1, "has_open_fd": false, "has_mapping": true, "mapping_only": true}
      ],
      "mapping_only_holder_pids": [13],
      "all_holders_in_restart_list": true,
      "outside_restart_pids": [],
      "counted_in_estimate": true
    }
  ]
}
```

持有者条件是“有打开的 FD **或** 有内存映射”。FD 与映射都按 `(st_dev, st_ino)` 归并到同一文件；同一进程的多条 FD/映射只产生一个持有者条目。

### 只计划重启其中一个进程

```bash
curl -sS -X POST http://127.0.0.1:8000/assessments \
  -H 'Content-Type: application/json' \
  -d '{"mountpoint":"/var/log/demo","restart_pids":[12]}'
```

因为最后一个持有者关闭 FD 前空间不会释放，所以该文件本次计入金额为 `0`；响应中会包含：

- `files[].outside_restart_pids`
- `files[].outside_holders`
- 顶层 `outside_holders`

## 复查与失效

创建评估后，进程正常运行时可反复复查：

```bash
ASSESSMENT_ID=asmt_...
curl -sS -X POST \
  "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/recheck" \
  | python -m json.tool
```

也支持 `GET /assessments/{id}/recheck`、`/review`、`/verify` 别名。直接请求 `GET /assessments/{id}` 默认也会做一次实时检查并更新状态；加 `?live=false` 只读取已存记录。Compose 还默认开启 2 秒一次的只读后台巡检（`ENABLE_BACKGROUND_WATCHER=true`），因此即使只轮询评估详情或列表，目标退出/持有者或块变化也会把记录置为 `stale`。

失效原因代码包括：

| 代码 | 含义 |
| --- | --- |
| `target_pid_exited` | 拟重启目标 PID 已退出 |
| `target_pid_reused` | PID 仍存在，但 `/proc/<pid>/stat` 启动时刻变化，说明 PID 已被复用 |
| `holder_added` | 相关文件出现新的持有者 |
| `holder_removed` | 原持有者关闭文件或退出 |
| `holder_pid_reused` | 持有者 PID 被不同启动时刻的进程复用 |
| `allocation_changed` | `st_blocks` / 实际分配磁盘块发生变化 |
| `logical_size_changed` | 逻辑文件大小发生变化 |
| `relevant_file_no_longer_open` | 原相关文件已无打开的 FD **且** 无内存映射 |
| `new_relevant_file` | 挂载范围内出现新的已删打开日志/文件 |

### 只关闭 FD、仍保留内存映射

如果持有者只是关闭了 FD，但进程仍 `mmap` 着同一个已删文件，且持有者身份、文件大小和分配块都没变，则**不会**判定失效：

- 该文件仍出现在 `files` / `current_estimate.files` 中，`holder_pids` 不变
- 该进程标记为 `mapping_only: true`，并出现在 `mapping_only_holder_pids`
- 若操作系统不允许 `stat` `/proc/<pid>/map_files`（无 `CAP_SYS_PTRACE`），无法从映射核实 `st_blocks`：
  - 该文件不计入预计释放量（`allocation_known=false`，`not_counted_reasons` 含 `allocation_unverifiable`）
  - 顶层 `estimated_reclaim_bytes` 为 `null`，并附带 `estimate_unavailable_reason` 与 `unverifiable_allocation_files` 说明
  - 状态为 `unable_to_confirm`，`valid` 为 `null`，原估计保留且未被标记为 `stale`
- 只要 `map_files` 可读，分配块数与文件大小仍可照常核对，估计继续有效

名单外进程即使只剩内存映射，也会出现在 `outside_holders`（带 `mapping_only: true`、`mapping_count`、`mapped_ranges`）中；对应文件不计入预计释放量。

失效后记录会变为：

```json
{
  "status": "stale",
  "valid": false,
  "stale": true,
  "invalid": true,
  "invalidated_at": "...",
  "invalidation_reasons": [
    {"code": "target_pid_exited", "pid": 12, "message": "..."}
  ]
}
```

原始估计值保留在记录和复查响应的 `original_estimate` 中，不会被覆盖。

### PID 复用如何识别

仅比较 PID 数字不可靠。服务在创建评估时记录：

- PID
- `/proc/<pid>/stat` 第 22 字段：进程启动后的 clock ticks
- `/proc/sys/kernel/random/boot_id`

复查时 PID 相同但启动时刻或 boot ID 不同，即判定为 PID 复用并使原估计失效。

## 无法确认全部持有者

扫描过程中如果出现以下情况，服务不会给出“看起来精确”的释放量：

- 无法列出 `/proc`
- 某些 PID 在扫描期间消失，不能排除它曾持有相关 FD 或映射
- 无权读取某些 `/proc/<pid>/fd` 或对 FD 执行 `stat`
- 无权读取某些 `/proc/<pid>/maps`，或映射条目因大小上限被截断
- 无法读取目标 PID 的启动时间，不能可靠识别 PID 复用
- 同一文件在一次扫描中读到不一致的分配块数
- 文件当前只剩内存映射，且 `/proc/<pid>/map_files` 不可访问，无法核实分配块数

此时响应为：

```json
{
  "status": "unable_to_confirm",
  "confirmable": false,
  "unable_to_confirm": true,
  "valid": null,
  "estimated_reclaim_bytes": null,
  "message": "无法确认全部持有者或磁盘块占用……",
  "scan_completeness": {
    "complete": false,
    "errors": [{"scope": "fd_dir", "code": "permission_denied", "pid": 123}]
  }
}
```

容器以 root 运行并在 compose 中加入 `CAP_SYS_PTRACE`，正常演示中可以完整检查同容器进程，包括读取 `/proc/<pid>/map_files` 核对映射文件的分配块数。若去掉该能力，仅剩映射的持有者仍会被列出，但当前释放量会返回空值并说明无法核实 `st_blocks`。

## 手工失效演示

先创建一个包含两个演示 PID 的评估，然后在另一个终端终止其中一个：

```bash
docker compose exec api sh -c 'kill "$DEMO_HOLDER_1_PID"'
curl -sS -X POST \
  "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/recheck"
```

响应应包含 `target_pid_exited` 和 `holder_removed`，状态为 `stale`。

## API 一览

交互式 OpenAPI 文档：`http://127.0.0.1:8000/docs`

无需外部依赖的值班员表单：`http://127.0.0.1:8000/ui`（可点击“从 /demo 填充”）。

| 方法和路径 | 说明 |
| --- | --- |
| `POST /assessments` | 创建评估 |
| `GET /assessments?mountpoint=...&restart_pids=1,2` | query 方式创建评估 |
| `GET /assessments` | 列出历史评估摘要 |
| `GET /assessments/{id}` | 获取记录；默认实时检查，`?live=false` 读取快照状态 |
| `POST/GET /assessments/{id}/recheck` | 复查并比较原快照 |
| `POST/GET /assessments/{id}/review` | recheck 别名 |
| `POST/GET /evaluate` | 创建评估的通用别名 |
| `GET /demo` | 发现演示日志、挂载点和两个持有者 PID |
| `GET /healthz` | 健康检查 |

同时挂载了 `/api/...` 和 `/api/v1/...` 路径别名。

## 磁盘计算说明

Linux `stat.st_blocks` 以 512 字节块为单位，表示文件实际已分配的磁盘块：

```text
allocated_bytes = st_blocks × 512
```

服务不使用 `st_size` 作为回收估计，因为稀疏文件或预分配文件的逻辑大小与实际占用可能不同。设备号和 inode 组成 `file_key`，两个演示进程持有同一个 inode，因此 64 MiB 演示文件只会被计算一次。

内存映射同样按设备号 + inode 归并。`/proc/<pid>/maps` 本身不含分配块数，只有 root + `CAP_SYS_PTRACE` 才能 `stat` 其 `map_files` 链接；拿不到时服务宁可返回空值并说明原因，也不会用映射长度冒充 `st_blocks`。

新评估只通过“当前有打开 FD 的已删常规文件”发现候选日志，避免把共享库、数据库段等所有已删映射都纳入；随后再把同一 inode 的映射持有者合并进来。复查则以原评估的文件键为追踪起点，所以 FD 全关、仅剩映射的原文件仍会被列出和核对。

默认评估所填挂载点/目录范围内所有“已删除但仍打开的常规文件”，并为每个文件返回 `log_like` 标记；如果值班员希望只保留文件名/路径像日志的结果，可在请求中加入 `"log_only": true`。套接字、管道、目录等非 `S_ISREG` 对象不会计入。

## 本地非 Docker 检查

核心扫描和状态逻辑只依赖 Python 标准库：

```bash
python -m py_compile app/*.py
```

安装 API 依赖后可运行测试：

```bash
pip install -r requirements.txt pytest httpx
pytest -q
```
