# StreamSmooth

Windows 11 影音链路诊断与卡顿优化工具，专为解决**电脑宽带充足但刷 B 站、抖音等网页/客户端依然频繁卡顿、转圈或高刷掉帧**的问题而设计。

**v2.0.0 起全面重写为纯 Rust 原生实现**：单文件 EXE 仅约 **1 MB**，后台守护进程仅占 **~7 MB** 内存；点击打开仪表盘时按需拉起独立原生 Win32 WebView2 子窗口，关闭窗口即 100% 释放界面内存，且不再弹出 Edge 浏览器窗口或欢迎页。

---

## 为什么宽带足够还是会卡？

1. **PCDN / MCDN 节点劫持**：视频平台在晚高峰优先调度家庭宽带组成的 PCDN（如 `*.mcdn.bilivideo.cn`、`*.szbdyd.com`、`*pcdn*`），上行拥塞导致拉流卡死；Windows 自带 `hosts` 不支持通配符，难以拦截动态编码节点。
2. **视频 CDN 默认走 IPv6 绕路 / HTTPDNS 绕过**：部分运营商 IPv6 链路在晚高峰更容易命中跨省绕路或边缘节点，且 `MyDouyin` / WebView2 会利用 `HTTPS` 记录（QTYPE 65）或直连 IPv6 绕过仅过滤 `AAAA` 的 DNS。
3. **QUIC / HTTP3 (UDP 443) 限速与丢包**：浏览器默认走基于 UDP 的 HTTP/3，在国内宽带大流量下常受路由器 NAT 或运营商 QoS 限速影响。
4. **Wi-Fi 周期扫频与显示合成冲突**：部分无线网卡（如 MediaTek MT7922 / RZ616）周期后台扫频 + TCP RSC 易跳 Ping；多显卡（独显 + 核显 + 虚拟显示）与 Windows 11 MPO 在高刷屏上易产生微卡顿。

---

## 核心功能

- **纯 Rust 双栈 Smart DNS 守护（`127.0.0.1:53` + `[::1]:53`）**
  - 启用 `IPV6_V6ONLY` 双栈监听并禁用 Windows `SIO_UDP_CONNRESET`（根治 `WSAECONNRESET 10054` 导致的监听线程退出），扩大 `SO_RCVBUF = 262144`，配备 16 线程有界工作池与 1024 条 LRU 缓存（45s TTL）。
  - 公网/视频 CDN 优先竞速支持 EDNS 的公共 DNS（`223.5.5.5` + `119.29.29.29`），避免局域网路由器 DNS 抢答返回单个拥塞节点 IP（局域网域名仍走路由器，公网超时自动回退）。
  - 毫秒级拦截 B 站 / 抖音动态 PCDN 域名（返回 `NXDOMAIN`），迫使播放器切换阿里云 / 腾讯云 / 华为云等官方商业 CDN。
  - 支持**仅对 21 个视频 CDN 后缀过滤 IPv6 (`AAAA` + `HTTPS`)**，不影响其他网站正常访问 IPv6。
  - 退出程序或异常中断时自动恢复网卡原始 IPv4/IPv6 DNS 配置，避免断网残留。
- **网络与 Wi-Fi 低抖动调优**
  - 一键通过 Chromium 系统策略禁用 Chrome / CentBrowser / Edge QUIC (`QuicAllowed = 0`)。
  - **防火墙拦截影音软件 IPv6 出站**（`-RemoteAddress '2000::/3'`），仅针对 `MyDouyin` / `WebView2` / `Douyin` / `bilibili` 等影音客户端；**自动检测 Edge WebView2 版本号升级并刷新防火墙规则路径与 RTX 独显绑定**。
  - 支持关闭 WLAN 周期后台扫频、锁定交流电源最高性能、调优 TCP `RSC` / `Pacing`（完整兼容中文 Win11 UTF-8 `netsh` 输出）；开机/休眠唤醒后等待 Wi-Fi 稳定连通再安全关闭扫频，关机/休眠/退出前自动恢复并在断网时自愈。
  - 内置 **Clash Verge Rev / Mihomo** PCDN 拦截 YAML 覆写规则一键复制。
- **显卡调度与高刷优化**
  - 一键开关 Windows 11 MPO（`OverlayTestMode = 5`）。
  - 自动探测本地浏览器、MyDouyin 及 **Edge WebView2** 并强制绑定高性能独显（`GpuPreference=2;`），支持生成带 `--use-angle=d3d11on12 --disable-quic` 的优化桌面快捷方式。
- **原生 Win32 WebView2 界面与托盘**
  - 原生 `Shell_NotifyIconW` 托盘图标 + PE `.rsrc` 内嵌多尺寸应用图标。
  - 按需启动独立的原生 Win32 WebView2 子窗口，遵循 Neutral Studio 设计规范，原生支持跟随系统 / 浅色 / 深色无缝切换（零闪烁、零 Emoji）。
  - 关闭仪表盘窗口后子进程立即退出，后台守护维持 ~7 MB 极低占用。
- **开机自启与全量快照还原**
  - 管理员模式下支持通过任务计划程序创建高权限开机任务（零 UAC 弹窗静默启动到系统托盘并自动拉起 Smart DNS）。
  - 兼容 `%LOCALAPPDATA%\StreamSmooth\backup_state.json`、`settings.json`、`operations.log`，支持一键恢复出厂默认或命令行 `--restore-all` 应急还原。

---

## 快速开始

### 方式一：直接下载运行（推荐）
前往本仓库 [Releases](../../releases) 页面下载最新 **`StreamSmooth.exe`**，双击即可运行（无需安装 Python 或额外 DLL，依赖系统自带 Edge WebView2 Runtime）。

> 如需开启「Smart DNS 守护」、「禁用 QUIC」、「防火墙 IPv6 拦截」、「MPO」或「高权限无 UAC 开机自启」，请在软件右上角点击 **提权重启** 或右键「以管理员身份运行」。

### 方式二：从源码构建

环境要求：Windows 10/11、Rust（`stable-x86_64-pc-windows-gnu` 自包含工具链，无需 Visual Studio）、Edge WebView2 Runtime。

```powershell
# 运行单元测试
cargo test

# 编译 release 并嵌入多尺寸 PE 图标（输出至 dist\StreamSmooth.exe）
powershell -ExecutionPolicy Bypass -File build_rust.ps1
```

> 旧版 Python + PyInstaller 实现已归档保留在 `legacy_python/` 目录。

### 命令行参数

- `--minimized`：启动时隐藏主窗口并驻留系统托盘
- `--autostart`：配合开机自启，自动根据配置拉起 Smart DNS（可选自动关闭 WLAN 扫频）
- `--selftest [out.json]`：无头自检（不修改系统设置）
- `--http-smoke [out.json]`：验证本地回环 HTTP 接口与鉴权（不修改系统设置）
- `--ui-smoke [out.json]`：启动隐藏原生 WebView2 窗口验证加载与退出（不修改系统设置）
- `--mem-bench [out.json]`：测量后台驻留工作集内存
- `--restore-all`：命令行应急恢复全部原始设置
