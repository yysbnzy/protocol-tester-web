# 变更记录

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循语义化版本。

## [v3.4.10] - 2026-12-03

### 新增

- **fatal Alert 的对端断连等待**：结构完整的 fatal TLS Alert 成功写入普通 TCP Socket 后，工具保持本地 Socket 并明确提示“等待对端主动断连”，不调用本地关闭接口，也不把发送成功伪装成车机已经断连
- 连接关闭诊断增加 `close_initiator` 和 `close_signal`，区分对端 FIN 与 RST；发送接口返回 `fatal_alert_sent`、`awaiting_peer_close`、`peer_close_observed` 和具体关闭记录

### 修复

- 后台监控收到对端 FIN 后显式完成本地 Socket 收尾，再按既有所有权规则清理 ADB 临时监听及工具新增防火墙规则；对端 RST 使用独立原因，不再混入普通连接异常
- 发送响应已经观察到对端关闭时，主页面立即撤销连接上下文、一键握手连接状态和模板可用状态；稍晚发生的关闭继续由两秒状态轮询处理，发送成功本身不会触发按钮失效

### 测试

- 后端全量：**248 通过 / 10 跳过**；Python 浏览器回归：**19 通过**；JavaScript 浏览器回归：**30 通过**
- 使用真实本地 TCP Socket 模拟车机：先接收七字节 fatal Alert，再由车机端主动发送 FIN，验证工具此前不提前关闭、随后被动完成关闭收尾，并保留 `peer / FIN` 诊断
- 覆盖 fatal／warning／`close_notify`／畸形 Alert 识别、发送失败不进入等待、后端确认 FIN 后按钮失效且前端不调用关闭接口；桌面与 390px 手机等待日志均正常显示，无控制台错误、HTTP 错误或页面横向溢出
- 沙箱没有真实车机或 Android 设备；车机是否解析 Alert 并主动断连仍取决于目标服务实现，需在真实车机环境复测，ADB `nc` 不会代替 TLS 服务处理 Alert

## [v3.4.9] - 2026-12-02

### 新增

- **ADB 网卡 IPv6 信息**：分别读取目标机 wlan*／eth* 的全部 IPv4 与 IPv6／前缀，保留 MAC、子接口和多地址展示；单一系列采集失败不影响另一系列及 ADB 状态
- ADB 地址行右侧新增“复制”文字按钮，复制完整原始地址且不带 IPv4／IPv6 标签；剪贴板权限不可用时提供页面内复制兜底

### 变更

- 长 IPv6 按面板宽度自动换行，地址列表不产生横向溢出；手机端复制按钮触控高度保持至少 44px
- 补充 443、8443 动态监听回归，明确目标端口同时用于 nc 启动、FIFO／日志路径、LISTEN 复核和界面状态；监听并不限定默认 80 端口，1024 以下端口仍需 root，高端口可尝试普通 shell

### 测试

- 后端全量：**237 通过 / 10 跳过**；Python 浏览器回归：**17 通过**；JavaScript 浏览器回归：**30 通过**
- 回归覆盖 IPv4／IPv6 混合地址、IPv6 采集失败降级、390px 长地址换行、精确地址复制和自定义 9443 端口请求
- 沙箱无真实 Android 设备，端口占用、目标机 nc 兼容性及实际网络可达性仍需目标环境复测

## [v3.4.8] - 2026-12-02

### 修复

- **ADB 监听就绪状态增强**：工具创建的临时监听必须同时通过 PID 存活和端口 LISTEN 检查；后台进程立即退出时不再误报“监听已就绪”，复用监听前也执行同样复核
- **握手源地址保持一致**：ADB 防火墙准备与 Socket 实际绑定复用同一次选择的电脑源 IPv4，避免网卡多地址或地址变化造成放行地址与连接地址不一致

### 变更

- `WinError 10065`／`EHOSTUNREACH` 和 `WinError 10051`／`ENETUNREACH` 分别归类为主机不可达和网络不可达，不再混入普通连接异常；提示明确区分于对端拒绝连接
- 握手失败也返回并打印电脑侧源 IP 与网卡；主机不可达时先在 Android 端只读复核 PID 和 LISTEN，再清理本工具新增资源，日志据此区分监听失效与电脑到设备的网络路径问题
- 入站／出站防火墙仍保持指定源 IP、TCP 和握手端口的最小放行，既有规则复用、失败回滚及只清理工具新增规则的行为不变

### 测试

- 后端全量：**234 通过 / 10 跳过**；新增进程退出、监听状态复核、`WinError 10065`、源地址一致性及“先复核后清理”回归
- Python 浏览器回归：**17 通过**；JavaScript 浏览器回归：**29 通过**
- 沙箱无真实 Android 设备；真实网卡路由、热点/AP 客户端隔离及硬件连接结果仍需目标环境复测

## [v3.4.7] - 2026-12-02

### 新增

- **TLS 常用检测模板**：新增 TLS 1.0、TLS 1.1、TLS 1.2 标准小型 ClientHello，Record、Handshake、Cipher Suites 与 Extensions 长度均按实际内容生成
- 新增 `close_notify`、`unexpected_message`、`bad_record_mac`、`record_overflow`、`handshake_failure`、`decode_error`、`protocol_version`、`unsupported_extension` 八种标准 Alert；这些 Alert 属于合法编码的错误通知，按钮保持蓝色
- 新增 Content Type `0xFF`、Version `0xFFFF`、Length `0`、Alert Payload `0300` 四类红色单字段异常模板，名称直接标明用途和错误值

### 变更

- 快捷模板总数调整为 23 个；移除内容重复的 `TLS_HELLO6`、`TLS_ALERT6`，保留 `TLS_HELLO`、`TLS_ALERT`、`TLS_INVALID` 作为兼容入口
- TLS 版本模板改用 `TLS-1.0`、`TLS-1.1`、`TLS-1.2` 区分，Alert 模板保留具体用途名称；唯一非法字段、字段按钮红色联动及点击模板不自动发送的行为保持不变
- 删除快捷栏“蓝色为合法包，红色为异常包；装载后使用主发送按钮”提示文字，仅通过按钮颜色区分合法与异常模板

### 修复

- **原始 TLS Socket 的非法 Payload 读取**：组包字段值按完整字段状态读取，确保界面选择 `Payload.payload = 0300` 后实际发送 `15 03 03 00 02 03 00`，不再误用合法 Payload

### 测试

- 后端全量：**229 通过 / 10 跳过**
- Python 浏览器回归：**16 通过**；JavaScript 浏览器回归：**29 通过**
- 逐一核对三种 ClientHello 的结构和长度、八种 Alert 的精确七字节 Record，以及四类异常帧的唯一非法字段与实际发送字节；桌面和 390px 手机端无页面横向溢出，手机模板触控高度为 44px

## [v3.4.6] - 2026-12-02

### 变更

- **快捷模板统一按“协议-字段”命名**：合法模板显示“协议-无字段”并保持蓝色，异常模板显示“协议-实际非法字段”并保持红色
- 按钮名称根据实际启用的唯一非法字段自动生成，运行日志使用相同名称，避免名称与组包状态不一致

## [v3.4.5] - 2026-12-02

### 变更

- **异常组包采用单变量控制**：每个报文最多启用一个非法字段，其余字段均取合法值；HTTP 异常模板默认仅使用非法请求行，TLS 异常模板默认仅使用非法 Content Type
- 改选其他非法字段时自动取消原字段，唯一非法字段按钮同步显示红色；取消最后一个非法字段后恢复合法状态及蓝色按钮
- `TLS HELLO` 与 `TLS HELLO6` 的 Record Length 恢复自动计算，不再为复现固定长度而误标为非法字段

## [v3.4.4] - 2026-12-02

### 变更

- **一键握手防火墙恢复最小放行**：撤销 v3.4.2 的双向全协议、全端口放行；入站仅允许所选网卡上来自源 IPv4、目标端口为本次握手端口的 TCP 流量，出站仅允许返回该源 IPv4、源端口为本次握手端口的 TCP 流量
- 临时规则继续按精确规则幂等复用；仅清理由工具本次新增的规则，添加失败时回滚已新增规则
- **快捷模板按报文性质着色**：移除额外的“发送合法包”和“发送异常包”按钮；合法包模板按钮显示蓝色，异常包模板按钮显示红色，点击模板仍只装载字段，由主发送按钮统一发送

### 修复

- **TLS 快捷模板被普通 TCP 连接误拦截**：`TLS HELLO`、`TLS HELLO6`、`TLS ALERT`、`TLS ALERT6` 和 `TLS 异常模板` 在 Socket 模式下通过当前普通 TCP 连接发送完整原始 Record，不再误走 TLS 应用数据加密分支；成功日志明确打印实际发送字节数

## [v3.4.3] - 2026-12-02

### 新增

- **独立异常快捷模板**：快捷按钮栏新增红色“HTTP 异常模板”和“TLS 异常模板”，装载后异常字段同步标红，但不自动发包
- HTTP 异常模板预置错误请求行、`G@T` 方法和 `HTTP/9.9`；TLS 异常模板预置非法 Content Type `0xFF`、Version `0xFFFF` 和 Length `0`，发送时保留原始异常字段供组包与复核

## [v3.4.2] - 2026-12-02

### 变更

- **一键握手防火墙范围调整**：临时入站规则改为放行所选网卡源 IPv4 到目标机 IPv4 的全部协议及端口，临时出站规则反向放行目标机 IPv4 到所选网卡源 IPv4 的全部协议及端口；不再限定 TCP 或握手端口
- 规则仍按两个 IP 和实际网卡限定，并保留幂等复用、失败回滚和只清理本次新增规则的行为

## [v3.4.1] - 2026-12-02

### 修复

- **Android 临时监听握手后立即断开**：`nc` 的 stdin 改用读写 FIFO，避免 Toybox 等实现将 `/dev/null` 的 EOF 传递给当前 Socket；监听启动失败和正常清理时同步回收 FIFO
- **断连原因被统一提示覆盖**：保留最近 100 条后台关闭诊断，状态接口对已知关闭记录返回 HTTP 410 和具体原因，前端直接展示对端关闭等真实诊断
- **握手成功后的快速关闭竞态**：监控线程先移除连接时，握手路由不再抛出 `KeyError`，并会立即清理本次新增的 ADB 监听及防火墙规则
- **手机端布局与触控**：支持单列流式布局、安全区和至少 44px 的触控目标；ADB 面板在窄屏按内容自动调整高度，捕获表格仅在内部滚动

### 新增

- **快捷模板双色发送**：保留模板按钮只装载不发送的行为，新增蓝色“发送合法包”和红色“发送异常包”；HTTP 模板可直接选择异常请求行发送

### 构建

- EXE 在打包阶段直接命名为 `ProtocolTester-v<版本号>.exe`，本地参数、VERSION 文件与 GitHub Release 使用同一版本解析逻辑

## [Unreleased] - 2026-11-13

### 新增

- **Payload 全链路编辑**：IP、TCP、UDP、ICMP、SOME/IP、DoIP 支持 `HEX`、`hex:`、`ascii:` 输入并真实拼接到发送字节；非法模式下的非 HEX 文本按 UTF-8 发送
- **长度自动联动**：SOME/IP Length 按固定 8 字节加 Payload 计算，DoIP Payload Length、UDP Length、IP Total Length 和 TCP/UDP/ICMP 下层长度由 Scapy 根据实际报文计算；选中非法长度字段后保留用户指定值
- **PCAP 选包回填**：支持 PCAP/PCAPNG/CAP 导入（最大 20 MB、最多 2000 条），选择单条报文回填 ARP、IP、TCP、UDP、ICMP、SOME/IP、SOME/IP-SD、DoIP 字段，随后可修改并发送
- **当前报文导出**：将当前编辑结果构建为真实字节并导出、下载 PCAP，便于 Wireshark 复核和用例留档

### 修复

- DoIP 不再固定发送 `Payload Length = 0` 的 8 字节裸头，SOME/IP 不再丢弃界面 Payload
- 单选 TCP/UDP/ICMP/应用协议时自动补齐 IP 与默认传输层，避免裸协议头进入 raw 发送
- 已包含 Ethernet 头的报文发送时不再重复封装二层头
- 空 Payload 不再被默认值回退逻辑写成 `0`；SOME/IP-SD 字段短名解析保留完整 `service`、`session` 等名称
- PCAP 导出改用现有 `export_packets` 实现并校验文件名，修复原路由调用不存在方法导致导出失败

### 测试

- 新增 13 项后端测试与 2 项 UI 测试，覆盖真实 Payload、非法长度、PCAP 导入导出、选包回填及重复 Ethernet 封装
- 后端全量：**102 通过 / 0 失败 / 10 跳过**
- UI 全量（排除需真实流量/EXE 的历史专项）：**25 通过 / 0 失败**
- 使用真实 DoIP PCAP 完成“导入 → 回填 → 模拟组包 → 导出下载”，重新解析导出文件并核对 Payload 一致

## [Unreleased] - 2026-10-31

### 修复

- **发送模式与实际行为不一致**：raw/npcap 统一走完整报文构建与 Scapy 发送；simulate 只组装、明确不调用发送接口；socket 仅保留 TCP/UDP/ICMP 原生路径，ARP、IP、应用协议及多协议组合在 socket 下发送前明确报错，不再静默切换
- **raw IPv4 目的 MAC 静默广播**：同网段通过 ARP 解析目标 MAC，跨网段解析下一跳网关 MAC，组播使用标准 `01:00:5e` 映射；解析失败直接返回可操作错误，支持 `eth_dst`/`eth_src` 手动覆盖
- **raw 单协议报文层级不完整**：TCP/UDP/ICMP 使用多协议构建器的单协议形式，自动携带 IP 层，避免仅发送裸传输层头

### 变更

- raw 发送响应和前端日志增加最终 Ethernet 源/目的 MAC 与 ethertype
- `/api/scapy/send` 新增 `mode`、`eth_dst`、`eth_src` 参数；未传 `mode` 时保持 raw 兼容旧调用

### 测试

- 新增 9 项后端测试：模式分发、禁止 socket 静默转换、同/跨网段 MAC、解析失败、组播和手动 MAC
- 新增 3 项 UI 测试：simulate 不发送、raw 模式参数与以太网日志、socket ARP 发送前拦截
- 后端全量：**89 通过 / 0 失败 / 10 跳过**

## [Unreleased] - 2026-09-11

### 修复

- **原始报文发送缺少以太网头**（`scapy_sender.py`）：`sendp(Raw(load))` 把裸三层报文直接发到线上，Wireshark 只能抓到 28 字节、ethertype 0x4455 的残帧，BPF `arp` 过滤器也匹配不到。现自动检测 ARP/IPv4/IPv6 并封装 Ethernet 头；ARP 源 MAC 取 Sender MAC（支持欺骗测试），目的 MAC 取 Target MAC 或广播；新增 `eth_dst`/`eth_src` 可选覆盖参数
- **ARP 非法 MAC 组装崩溃**（`packet_assembler.py`）：Sender/Target MAC 填入 `GG:GG:...` 等非法值时 `fromhex()` 直接抛异常导致组装失败。新增 `_mac_to_bytes` 容错转换，提取合法十六进制字符、不足补 `F`，非法字段可正常组包发送
- **配置持久化读取断裂**（`config_manager.py`）：`update_settings` 能写入但没有对应 getter，补充 `get_settings()`
- **前端字段默认值不加载**（`utils.js`）：`legalDefaults` 对象字面量多一个逗号导致整个文件 SyntaxError，`protocolFields`/`legalDefaults`/`selectedProtocols` 全部未定义
- **脚本重复加载**（`index.html`）：底部重复引入 `app.js`/`capture.js`，顶层 `const STORAGE_KEY`、`let timeFormat` 重复声明报错
- **主题管理重复实现**（`app.js`）：删除与 `theme.js` 冲突的主题代码块，由 `theme.js` 统一负责

### 变更（仓库整理）

- 删除冗余文件：`style.css.bak/.old/.RESTORE_ME`、`tcp_routes_fixed.py`（死代码）、根目录浏览器快照 `index.html`、残留状态文件
- 35 个调试/修复/发布脚本归档至 `scripts/`
- 11 张测试截图移至 `docs/screenshots/`，评审与报告文档移至 `docs/`
- 重写 `README.md` 项目结构（补充 `routes/`、`scripts/`、`docs/`）
- 新增本变更记录

### 测试

- 后端测试：**80 通过 / 0 失败 / 10 跳过**（跳过项需 Windows + Npcap 环境）
- UI 测试（Chromium）：**20 通过 / 0 跳过**，恢复此前被 skip 的 `test_load_default_config`

---

*历史版本（v3.0 及之前）的变更记录见 `docs/REVIEW_2026-06-03.md` 与 git 提交历史。*
