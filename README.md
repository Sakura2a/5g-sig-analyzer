# 5g-sig-analyzer

轻量级纯 C11 离线 **4G (S1AP) / 5G (NGAP)** 信令抓包解析与拓扑可视化工具。零第三方运行时依赖，直接解析 PCAP / PCAPNG 文件，自动生成网络拓扑图、信令偶联表与过程成功率报告。
> 注：以下预览图中的 IP、PLMN、TAC、CellID 等网络参数及统计数据均为脱敏后的模拟数据，仅作功能展示。
## 效果预览

### 1. 4G / 5G 网络拓扑图
自动识别 eNB/gNB、MME/AMF、真实 SGW（S1AP）及 GTP-U 用户面节点（支持 `/24` 网段归并与 Top 6 折叠悬停）。
![网络拓扑图](docs/images/topo-network.jpeg)

### 2. 成功率与错误原因分析
统计 Attach、TAU、Service Request、E-RAB、切换、Paging 成功率及 Top 3 异常原因。
![成功率分析](docs/images/topo-success.jpeg)

### 3. 信令偶联拓扑与关键信令统计
自动合并多归属 SCTP 偶联、区分业务链路与纯心跳链路，并统计明文/加密 NAS 过程分布。
![信令偶联拓扑](docs/images/topo-main.jpeg)

### 4. Cell 与核心网详情
提取全量 CellID、PLMN、TAC 与核心网节点映射关系。
![Cell与核心网详情](docs/images/topo-detail.jpeg)

## 快速开始

### 1. 编译（Linux）
依赖：`gcc`/`clang`、`cmake >= 3.16`、`python3`（用于静态页面预览）。

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DENABLE_ASAN=OFF
cmake --build build -j
```

### 2. 解析抓包

```bash
# 解析单个文件或整个目录（自动在当前目录生成 topo.json / topo.html / topo-detail.html）
./build/lr_offline_tool /path/to/pcaps
```

### 3. 浏览器查看结果

```bash
python3 -m http.server 8082
```

打开 `http://<你的IP>:8082/index.html` 即可通过左侧导航切换全部视图。

## 常用参数
* `--analyze-dir <dir>`：批量合并分析目录下所有 `.pcap` / `.pcapng`
* `--proto s1ap|ngap`：仅分析指定协议
* `--errors-only`：仅导出异常包
* `--replay-frame <N> <file.pcap>`：单帧靶向回放调试
