# Network Traffic Light / 网络状态红绿灯（独立后台程序）

Windows 桌面上一个独立的网络状态红绿灯：不需要启动 DSH，也不依赖 DSH 插件。程序启动后可在 Windows 登录时自动运行，并在主显示器的任务栏上显示红绿灯；鼠标停在灯上显示近 24 小时网络波动、当前状态和实时网络指标。鼠标移到悬浮窗的任一指标小窗上时，右侧会显示占用该指标的程序。

需要 Windows 10/11 和系统自带的 .NET Framework 4.8（Windows 10/11 默认包含）。当前 Windows 10 已实测，Windows 11 未实测。按程序统计上行/下行流量依赖 Windows ETW 和管理员权限；连接数程序列表读取系统 TCP 表。当前安装环境使用 Administrator 账户且 UAC 已关闭。

## GitHub

- 源码仓库：[zhaoxinglf/network-traffic-light](https://github.com/zhaoxinglf/network-traffic-light)
- 最新发行包：[Releases](https://github.com/zhaoxinglf/network-traffic-light/releases/latest)
- DSH 插件：[zhaoxinglf/dsh-network-traffic-light](https://github.com/zhaoxinglf/dsh-network-traffic-light)

从 Releases 下载最新 `NetworkTrafficLight-1.2.0.0.zip`，解压后运行其中的 `install.ps1`，或者直接运行 `dist\NetworkTrafficLight.exe`。源码仓库不包含 `dist\` 构建产物；如果从源码安装，请先按“构建”一节生成 `dist\`。

## 功能

- 任务栏上显示横向红绿灯：红=网络断开、黄=网络拥堵、绿=网络良好；当前状态对应的灯高亮，其余两盏保持暗色。
- 鼠标悬停在灯上约 0.25 秒显示悬浮窗。悬浮窗是置顶、鼠标可穿透、不抢焦点的覆盖层。
- 鼠标可以从任务栏的红绿灯移到悬浮窗上；指针在红绿灯、悬浮窗或程序列表上时，面板不会立即消失。移开约 0.5 秒后隐藏。
- 悬浮窗显示：
  - 当前状态和延迟。
  - 近 24 小时延迟/状态波动图：绿色为网络良好、黄色为网络拥堵、底部红色短刻度表示网络断开。
  - 实时上行、下行速度和连接数，约每秒刷新。
- 鼠标移到悬浮窗的“上行 ▾”“下行 ▾”或“连接数 ▾”小窗上时，在右侧显示对应程序列表：最近 1 秒上行/下行速度前 5，或当前活动 TCP 连接数前 5。
- 通知区域没有红绿灯图标；红绿灯只显示在任务栏。
- 历史数据最多保留 24 小时，并保存到本机；重启程序或重新登录后，仍在 24 小时窗口内的历史会被加载。

### 按程序统计

- 上行/下行列表来自 Windows ETW（`Microsoft-Windows-Kernel-Network`）的 TCP/UDP 发送/接收事件，约每秒统计最近 1 秒的速度并按速度排序。
- 连接数列表读取系统当前 TCP 连接表，只统计活动连接（排除 `TIME_WAIT`、`LISTEN` 和仅绑定未连接的条目），与悬浮窗“连接数”的状态口径一致；每行显示当前连接数。
- 三类列表都会排除程序自身（`NetworkTrafficLight.exe`）；上行/下行列表还会排除回环地址（含 `127.0.0.0/8` 和 `::1`）。程序按可执行文件名显示，多个同名进程会合并显示。
- 上行/下行列表和悬浮窗“上行/下行”总速率的口径不同（总速率来自网卡 IPv4 统计，列表来自 ETW 进程归属），数值不要求一致。连接数列表只显示前 5 个程序且排除了程序自身，合计也可能少于悬浮窗连接数。
- 如果流量经过本机 VPN、代理、加速器或安全软件转发，ETW 可能把部分或全部流量记在转发程序名下，而不是原始应用。
- 上行/下行列表需要管理员权限和 Windows 自带的 PowerShell / `EventTracingManagement` 模块；无法启动 ETW 时，这两类列表显示“按程序统计暂不可用”。连接数列表不依赖 ETW；如果读取系统 TCP 表失败，会显示“连接程序统计不可用”。
- 红绿灯、24 小时历史、网卡总速率和连接数总计不依赖上述程序列表。

### 探测规则

每约 5 秒发起一轮探测，并发请求以下三个小型公共文件；收到第一个成功响应就决定状态并取消其余请求，只有全部失败才判定为红色（每个请求 4 秒超时，800 ms 以上为拥堵）：

- `https://www.baidu.com/favicon.ico`
- `https://www.deepseek.com/favicon.ico`
- `https://connectivitycheck.gstatic.com/generate_204`

请求不携带凭据、不使用缓存、不发送 Referer。请求不读取响应正文。

### 实时指标定义

- 上行/下行速度：当前处于 Up 状态、非回环、非隧道的活动 IPv4 网络接口的发送/接收字节速率汇总，约每秒更新一次。不包含 IPv6 流量，VPN 或虚拟网卡可能导致重复计数。
- 连接数：活动 TCP 连接数，不含 `TIME_WAIT` 状态。
- 延迟来自上面的探测结果，不是带宽或丢包测量。

### 历史数据

历史数据保存到 `%LOCALAPPDATA%\Network Traffic Light\history.tsv`。程序启动时加载最近 24 小时的数据，并持续追加新采样；超过 24 小时的记录会被清理。历史文件与程序自身分开保存，重启程序或重新登录不会清空；如果删除该文件，历史会重新从空开始。程序未运行的时段不会产生采样，因此曲线可能在这些时段出现空缺。

## 安装与启动

下面的安装脚本适用于已经包含 `dist\` 目录的发行包或已构建的源码目录。

普通安装路径为：

```text
%LOCALAPPDATA%\Programs\Network Traffic Light\NetworkTrafficLight.exe
```

安装脚本会：

- 复制程序、TraceEvent 运行库、README 和第三方声明到上述目录。
- 在当前用户的启动文件夹创建 `Network Traffic Light.lnk`，登录 Windows 后自动启动。
- 在开始菜单创建“Network Traffic Light”文件夹，内含“Start Network Traffic Light”和“Stop Network Traffic Light”。

运行安装脚本（从本目录执行）：

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

如安装后想立即启动：运行开始菜单中的“Start Network Traffic Light”，或在 PowerShell 中执行 `Start-Process "$env:LOCALAPPDATA\Programs\Network Traffic Light\NetworkTrafficLight.exe"`。

> 按程序统计下载流量需要管理员权限。若使用标准用户账户登录，或 UAC 下以普通权限启动程序，程序列表会显示为不可用；需要以管理员身份运行程序，或使用管理员账户并允许登录启动时具有管理员权限。

## 退出与禁用开机启动

- 退出：运行开始菜单“Network Traffic Light”文件夹中的“Stop Network Traffic Light”，或执行：

```powershell
& "$env:LOCALAPPDATA\Programs\Network Traffic Light\NetworkTrafficLight.exe" --quit
```

- 禁用开机启动：任务管理器 → 启动应用 → 禁用“Network Traffic Light”；或删除启动文件夹中的 `Network Traffic Light.lnk`。
- 程序是单实例的；重复启动时不会再创建一个红绿灯。
- 卸载：先退出程序，再删除安装目录以及启动文件夹和开始菜单中的相关快捷方式。历史数据在 `%LOCALAPPDATA%\Network Traffic Light\history.tsv`，可自行删除。

## 与 DSH 插件的关系

独立的 Network Traffic Light 与 DSH 的“网络状态红绿灯”插件（[仓库](https://github.com/zhaoxinglf/dsh-network-traffic-light)）可以同时安装：

- 独立程序正在运行时，DSH 插件的 Host 端会检测到它，并跳过自己的任务栏红绿灯，避免出现两个相同的任务栏灯。
- DSH 窗口右下角的小红绿灯仍由 DSH 插件提供；它和独立程序各自独立探测网络。
- 如果独立程序没有运行，DSH 插件仍可在其任务栏上提供原来的任务栏红绿灯作为回退。

## 构建

需要 .NET Framework 的 C# 编译器（`csc.exe`）。在 PowerShell 中运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

默认输出 `dist\NetworkTrafficLight.exe`，并会同时复制 `lib\TraceEvent` 中的运行库到 `dist`。源码在 `src\NetworkTrafficLight.cs`，图标在 `assets\app.ico`。TraceEvent 与 `System.Runtime.CompilerServices.Unsafe` 的第三方许可见 `THIRD-PARTY-NOTICES.md`。

## 限制

- 仅支持主显示器上的水平任务栏；竖向任务栏、任务栏自动隐藏/隐藏、全屏应用覆盖任务栏时，红绿灯会隐藏。
- 它是在任务栏上方的置顶覆盖层，不是嵌入资源管理器任务栏的控件；它位于任务栏“运行中应用”区域的右端并避开通知区域，但任务栏按钮排满时可能覆盖最右侧按钮（鼠标点击仍可穿透到下层）。
- 不显示在通知区域，也没有托盘图标；设置/退出通过开始菜单快捷方式或 `--quit` 完成。
- 悬浮窗、程序列表和任务栏红绿灯的文字跟随 Windows 显示语言（中文或英文）。
- 按程序统计的上行/下行列表只反映 ETW 能归属到进程的外部 TCP/UDP 发送/接收流量；连接数列表读取系统 TCP 表。系统或受保护进程可能只显示 PID，代理、加速器或 VPN 可能改变进程归属。
- 全屏游戏或独占显示模式下，桌面之上方的悬浮窗可能被游戏覆盖；任务栏红绿灯仍可能可见。
- 历史只保留最近 24 小时；程序未运行的时段不会产生采样，曲线会出现空缺。

## 许可证

本项目采用 MIT 许可证，详见 [LICENSE](LICENSE)。TraceEvent 等第三方组件的许可见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
