# Release Notes — v1.0.0

首个正式发布版本，完整覆盖离线 PCAP/PCAPNG 解析、IPv4 分片重组、SCTP 多归属偶联合并、4G S1AP / 5G NGAP + NAS 位级解码、UE 过程成功率与 Top-3 故障原因分析，以及四页面静态 Web 拓扑控制台。

## 核心验证指标

在标准 Linux 环境（Release 编译，`-O2`）下，对 **33 个连续抓包文件**（总计约 6.6 GB）执行 `--analyze-dir` 跨文件去重合并分析的实测结果：

| 指标项 | 实测结果 |
| :--- | :--- |
| 分析抓包文件数 | **33** 个 |
| 扫描总帧数 | **6,689,130** 帧 |
| 成功解码信令 PDU（`decoded_pdus`） | **16,530** 条 |
| IPv4 分片重组 | 已重组 **295,208** / 未重组 **0** |
| 归并后官方口 SCTP 偶联 | **11** 条（4G 业务 **7** + 4G 纯心跳 **2**；5G 业务 **2**） |
| 4G 节点识别 | 业务 MME **7** 个（按 `MME_GROUP_ID` 自动分组）、真实 SGW（S1AP）**5** 个、GTP-U 对端 **53** 个（归并 **13** 个 `/24` 网段） |
| 5G 节点识别 | 业务 AMF **2** 个、SMF/UPF GTP-U 对端 **11** 个（归并 **5** 个 `/24` 网段） |
| Release 性能与内存 | 33 文件全量扫描约 **7.5 s**，峰值常驻内存（RSS）约 **2.4 MB** |

## 主要能力与 Batch 15 拓扑展示优化

### 1. 4G / 5G 纯 SVG 网络拓扑图优化（Batch 15）
- **真实 SGW（S1AP）高亮卡片**：从 S1AP `InitialContextSetupRequest` / `E-RABSetupRequest` 提取并去重真实 SGW IP，在 4G 用户面框上方以独立高亮卡片展示（共识别 **5** 个真实 SGW），鼠标悬停可查看每个 SGW 关联的 MME 列表。
- **GTP-U `/24` 网段自动归并**：按 `/24` 网段聚合全部 GTP-U 对端节点，统计每个网段的 IP 数与 GTP-U 总包数（如 4G 53 个 IP 自动归并为 13 个 `/24` 网段，5G 11 个 IP 归并为 5 个 `/24` 网段），避免把同网段多接口 IP 误判为几十台独立设备。
- **Top 6 精简展示 + 折叠悬停**：4G 框内仅展示流量 Top 6 IP，底部折叠提示 `+ 其余 47 个节点（悬停查看全部）`；5G 框内展示 Top 3 IP，底部折叠提示 `+ 其余 8 个节点（悬停查看全部）`，悬停均按 `/24` 网段分组展示完整清单。
- **全宽一屏对齐布局**：4G 与 5G 外层白框统一 `width: 100%` 并共用三列（基站 → 核心网控制面 → 用户面）坐标体系，容器高度按三列最大值动态计算，彻底消除错位与底部裁切。

### 2. 控制台与核心引擎亮点
- **多页静态网关壳子（`index.html`）**：通过单文件 JS 导航数组挂载 `topo.html`（偶联与 NAS 统计）、`topo-detail.html`（Cell 与含 `SGW IP` 列的核心网详情）、`topo-success.html`（4G/5G 成功率与 Top-3 故障原因）、`topo-network.html`（网络拓扑图），无需后端数据库，一条 `python3 -m http.server 8082` 即可预览。
- **严格 3GPP 统计口径**：支持 4 档优先级回填 `MME_GROUP_ID` / `MME_CODE`、`RerouteNASRequest` 内层 `InitialUEMessage` 递归解包、NAS 安全头明文/加密拆解、3GPP 真实异常告警收紧口径，以及 `尝试数 = 成功 + 失败 + 未知` 的成功率核算模型。

## 质量与回归验证

- 编译规范：GCC/Clang `-Wall -Wextra -Wshadow -Wformat=2` 下 **0 Warning / 0 Error**（Debug 与 Release 均已验证）。
- 单元测试与 CLI 集成：`ctest` **13 / 13 PASS**（Release 与 ASan/UBSan 均启用 `-UNDEBUG` 全量断言校验）。
- 内存与畸形包安全回归：`bash tests/run_tests.sh build` **9 / 9 PASS**，`AddressSanitizer` + `UndefinedBehaviorSanitizer` 零越界、零泄漏、零未定义行为。
