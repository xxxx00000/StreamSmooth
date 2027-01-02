# StreamSmooth

Windows 11 影音链路诊断与卡顿优化工具，专为解决**宽带充足但刷 B 站、抖音依然卡顿、转圈或高刷掉帧**的问题而设计。

**v3.0.0 采用深模块架构重构 + 4 套纯本地可切换 UI 风格（每套含独立浅/深双主题）**：单文件 EXE 仅 **`~1.14 MB`**，纯 Rust 后台守护仅占 **`~8 MB`** 内存；启用 Per-Monitor V2 高 DPI 感知保障 4K 屏幕锐利渲染；点击打开界面时按需拉起独立原生 Win32 WebView2 子窗口，关闭即 100% 释放界面内存，绝不弹出 Edge 浏览器窗口。

---

## 核心特性

- **纯 Rust 双栈 Smart DNS 守护（`127.0.0.1:53` + `[::1]:53`）**
  - 启用 `IPV6_V6ONLY` 双栈监听并禁用 Windows `SIO_UDP_CONNRESET`（根治 `WSAECONNRESET 10054`），`SO_RCVBUF = 262144`，16 线程有界工作池与 1024 条 LRU 缓存（45s TTL）。
  - **EDNS 公共 DNS 优先竞速**：公网与视频 CDN 优先并发查询 `223.5.5.5` + `119.29.29.29`（仅超时才回退局域网路由器，局域网域名仍优先走路由器），并优先采纳 `RCODE = 0 / 3`。
  - 毫秒级拦截动态 PCDN 域名（`NXDOMAIN`），仅对 21 个视频 CDN 后缀过滤 `AAAA(28)` 与 `HTTPS(65)` 记录，不影响其他网站访问 IPv6。
  - **孤儿回环 DNS 自动救援与安全退出**：启动时自动检测并接管/修复遗留在 `127.0.0.1` / `::1` 的网卡 DNS（即使标准权限也能接管回环 53 端口）；非管理员退出绝不误删 `system_dns_config` 备份；管理员模式下使用高速 `netsh` 切换与还原双栈 DNS；`--relaunch-wait` 消除提权切换时的单例互斥锁竞争。
- **网络、防火墙与无线低抖动调优**
  - 禁用浏览器 QUIC (`QuicAllowed = 0`)；防火墙仅拦截影音客户端 `2000::/3` IPv6 出站（排除 Chrome/Edge）。
  - **自动检测 Edge WebView2 数值版本升级**：启动及每 30 分钟纯目录扫描（零 PowerShell 轮询），自动刷新防火墙规则与 RTX 独显绑定并清理失效旧版本注册表项。
  - **WLAN 周期扫频安全控制**：开机/休眠唤醒后等待连续 2 次连通并 Ping 通网关 + 5s 稳定期再关闭扫频；退出、关机、注销及休眠前自动恢复，断网时立即自愈。
  - TCP 低抖动调优（`RSC` / `Pacing`，兼容中英文 UTF-8 `netsh` 输出）、无线交流电源最高性能、Clash Verge / FlClash YAML 规则一键复制。
- **显卡调度与高刷渲染**
  - Windows 11 MPO 开关（`OverlayTestMode = 5`）、多显卡强制绑定独显（`GpuPreference=2;`）、生成 `--use-angle=d3d11on12 --disable-quic` 优化桌面快捷方式。
  - 进程启动即启用 Per-Monitor Aware V2 高 DPI 感知，按当前显示器 DPI 缩放窗口尺寸、最小尺寸与图标，并处理 `WM_DPICHANGED` 跨屏拖动。
- **可靠的 Windows 11 系统托盘**
  - 监听 `RegisterWindowMessageW("TaskbarCreated")` 并通过 `ChangeWindowMessageFilterEx(..., MSGFLT_ALLOW)` 放行 UIPI，结合定时重试（`TIMER_TRAY_RETRY`）解决开机自启早于 Explorer 通知区域初始化导致的托盘消失问题；使用 DPI 适配图标与 `NIF_STATE` 清除隐藏位，支持单击/双击唤起与右键菜单。
- **纯本地无 UI 状态层 + 4 套可实时切换 UI 风格（共 8 套浅/深组合）**
  - 零外部字体/CDN 请求，100% 本地离线秒开；`<head>` 同步防闪屏脚本同时恢复 `ui_style` 与 `theme`，联动原生 Win32 首帧背景色。
  - **Apple 精致桌面风**：macOS Source List 半透明侧栏、Inset 分组列表、经典绿轨开关与同心圆角。
  - **Material 3 现代动态风**：5 级 Surface Container 色调阶梯、Expanded Navigation Rail、Extended FAB 与宽轨勾选开关。
  - **Nothing 极客工业风**：顶部横向工程导航栏（`[ OVERVIEW ]`）、`16px` 点阵底纹、零阴影/零模糊纯平、20 格分段进度条、内联状态条替代 Toast 与克制信号红 `#D71921`。
  - **Spatial 空间玻璃风**：visionOS 氛围衬底、左侧悬浮胶囊 Ornament 导航、中央玻璃主窗与底部 Ornament 控制坞，支持凝视高光与 `prefers-reduced-transparency` 降级。
  - 全风格遵守 `better-ui` 与 `web-design-guidelines`：单色 SVG（零 Emoji）、`tabular-nums`、`:focus-visible`、`@media (hover: hover)`、`prefers-reduced-motion`、令牌过期（`403`）自动刷新。

---

## v3.0.0 模块结构

```text
src/
├── main.rs                    # 极薄入口：HiDPI、CLI 分发、--relaunch-wait 单例交接、组装 WinHost 与 AppService
├── platform/                  # 外部系统 Seam (HostPort) 与 Windows/Fake Adapter
│   ├── mod.rs                 # HostPort trait 与通用工具
│   ├── win_host.rs            # Windows 生产 Adapter
│   ├── fake_host.rs           # 内存测试 Adapter (#[cfg(test)])
│   ├── tray.rs                # Win32 托盘 (TaskbarCreated + UIPI + 重试定时器 + 电源事件)
│   └── webview_win.rs         # 原生 Win32 WebView2 子窗口宿主 (Per-Monitor V2 HiDPI)
├── store/mod.rs               # SnapshotStore (first-write-wins + JSONL) & SettingsStore (含 ui_style)
├── dns/                       # Smart DNS 深模块 (packet / policy / server / DnsGuard 孤儿救援)
├── engine/                    # AppService 门面 + diagnostics / network_tuning / gpu_tuning / autostart
└── transport/                 # loopback HTTP 服务 (X-Auth-Token) 与无损 smoke 校验器

ui/
├── index.html                 # 语义化壳层 + 防 FOUC (style + theme) 初始化
├── core/                      # 100% 无 UI 状态与命令层
│   ├── api.js                 # 令牌鉴权 RPC 客户端（含 403 自动刷新）
│   ├── store.js               # 响应式状态树与派生 selectors
│   └── actions.js             # 全部业务命令与可见性感知轮询
├── app/                       # DOM 适配层
│   ├── theme-bridge.js        # 同步 data-style / data-theme / localStorage / ?tab=
│   ├── render.js              # 声明式 DOM 渲染器
│   └── main.js                # 根级事件委托与桌面快捷键 (Alt+1..5 / Ctrl+R / Ctrl+,)
└── styles/
    ├── base.css
    ├── shell.css
    ├── style-apple.css
    ├── style-material.css
    ├── style-nothing.css
    └── style-spatial.css
```

> 100% 兼容原有 `%LOCALAPPDATA%\StreamSmooth\` 下的 `backup_state.json`、`settings.json` 与 `operations.log`；旧版 Python 实现保留在 `legacy_python/`。

---

## 快速构建与验证

```powershell
# 运行全部离线/回环单元测试
cargo test

# 编译 release 并嵌入多尺寸 PE 图标（输出至 dist\StreamSmooth.exe）
powershell -ExecutionPolicy Bypass -File build_rust.ps1
```

命令行参数：`--minimized`、`--autostart`、`--relaunch-wait`、`--ui-window <url>`、`--selftest [out.json]`、`--http-smoke [out.json]`、`--ui-smoke [out.json]`、`--mem-bench [out.json]`、`--restore-all`。
