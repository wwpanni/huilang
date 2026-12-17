# HuiLang

> **一台服务器，多个互不可见的租户。**
> 多租户 Xray（VLESS/REALITY）+ Hysteria2 管理面板，按租户隔离进程、独立面板入口与流量配额。

HuiLang 面向需要把一台 VPS 拆分给多个用户/租户使用的场景。主面板负责系统状态、主 VLESS/Hysteria2 节点、用户、防火墙和租户管理；每个租户通过自己的 Limit 面板管理自己的节点和流量，互相看不到对方的配置。

本项目基于 [Hive](https://github.com/sebastian7577/hive)（MIT 许可）改名并二次开发，原始版权声明保留在 [LICENSE](LICENSE)。

## 功能一览

- **主面板**：系统状态、VLESS（REALITY）节点、Hysteria2 节点、端口转发、用户与流量、ufw 防火墙、Limit 租户管理、自动 HTTPS 证书、登录账号设置。
- **Limit 多租户面板**：每个租户拥有独立的面板地址（随机端口 + 随机路径 + 独立账号）、自己的 VLESS/Hysteria2/中转节点和独立的总流量配额。
- **租户隔离**：每个租户的 Xray 和 Hysteria2 都是独立 systemd 进程，运行在各自沙箱中；租户 Web 进程非 root，只能通过受限 root helper 操作自己的单元和端口。
- **自动 HTTPS**：安装时自动申请 Let's Encrypt IP 证书，主面板和 Limit 面板共用；通过 systemd timer 自动续期，失败时保留自签证书回退。
- **开箱即用**：节点端口自动选择、防火墙自动同步、REALITY 密钥自动生成、Hysteria2 参数预置合理默认值。
- **中文界面**：面向中文用户使用场景，界面和文档默认使用中文。

## 主面板（管理员）

### 系统状态

实时显示：

- CPU、内存、Swap、磁盘占用；
- Xray 运行状态与版本；
- 系统运行时间、系统负载；
- 当前 TCP / UDP 连接数；
- 实时上下行速度、节点服务累计流量、网卡累计流量；
- 最后刷新时间。

系统状态卡片还可以分别**重启 VLESS（Xray）**和**重启 Hysteria2**服务。

### VLESS / REALITY 节点

- 新增、暂停/恢复、删除 VLESS 节点；
- 使用 REALITY + TCP，自动生成 REALITY 密钥和客户端 UUID；
- 可配置节点名称、端口、SNI/伪装目标；
- 自动选择未占用端口，避免端口冲突；
- 一个 VLESS 节点同时支持承载 TCP 和 UDP 流量。

### Hysteria2 节点

- 新增、暂停/恢复、删除 Hysteria2 节点；
- 每个节点可以独立设置端口、SNI、伪装网站和流量统计端口；
- 自动生成节点密码；
- 节点使用自签证书，客户端需要信任自签证书；
- 用户可在「用户」卡片中绑定到该 Hysteria2 节点。

### 端口转发（中转）

- 添加、暂停/恢复、删除 TCP/UDP 中转规则；
- 指定本机监听端口、目标 IP/域名和目标端口；
- 每条规则单独统计上下行流量；
- 防火墙会自动放行 TCP+UDP，不需要手动维护端口。

### 用户与流量

- 新增用户、删除用户、暂停/恢复用户；
- 将用户绑定到任意 VLESS / Hysteria2 节点；
- 单独统计每个用户的累计流量；
- 支持清零单个用户的流量；
- 支持修改用户的 VLESS UUID 和 Hysteria2 密码；
- 支持导出单个用户的分享链接、二维码和 Clash-YAML 配置。

### Limit 租户管理

在主面板中：

- 创建/删除 Limit 租户；
- 为每个租户生成独立的面板路径、独立端口、随机用户名和密码；
- 查看每个租户的面板地址、流量使用情况和配额；
- 调整租户总配额：降低到已用量以下会立即停用该租户，调高后恢复；
- 清零租户已用流量；
- **总开关**一键暂停或恢复全部 Limit 服务；
- 租户创建和删除会自动同步对应的 Xray/Hysteria2 进程和服务。

### 防火墙（ufw）

- 查看当前 ufw 规则；
- 添加、删除端口放行规则；
- 为规则添加备注；
- 提示面板端口对任意 IP 开放的风险，可一键放行当前 IP；
- 节点端口、中转端口变化时自动对账 ufw（VLESS→`tcp+udp`，Hysteria2→`udp`，中转→`tcp+udp`）；
- 同时覆盖 IPv4 与 IPv6；
- 提供静态防火墙快照（开机恢复），避免重启后策略丢失。

### 自动 HTTPS 证书

- 安装时自动向 Let's Encrypt 申请服务器公网 IPv4 证书；
- 主面板和 Limit 面板都使用该证书；
- 默认账户邮箱为 `admin@huilang.me`，可用 `HUILANG_ACME_EMAIL` 覆盖；
- 证书有效期约 6 天，由 `huilang-cert-renew.timer` 自动续期；
- 需要 TCP/80 对公网开放（HTTP-01 验证）；
- 如果证书申请失败，面板继续使用自签证书，安装输出会给出警告；
- 注意：面板证书（Let's Encrypt）和 Hysteria2 **节点**证书（自签）是两套独立证书，节点客户端仍然需要信任 Hysteria2 的自签证书。

### 登录账号设置

登录主面板后，点击右上角的 **「修改账号」** 可以：

- 修改面板登录用户名（留空则保持不变）；
- 修改面板登录密码（至少 8 位，留空则保持不变）；
- 修改前需要输入原密码；
- 修改后立即生效，无需重启；
- 如果用户名被修改，下次登录使用新用户名。

## Limit 租户面板

每个租户通过主面板生成的专属地址登录：`https://<服务器IP>:<随机端口>/<随机路径>/login`。

租户登录后可以：

- 查看自己的总流量配额、已用流量和百分比进度条；
- 管理自己的 VLESS 节点（新增、暂停/恢复、删除、复制链接、二维码、导出 YAML、修改 UUID）；
- 管理自己的 Hysteria2 节点（新增、暂停/恢复、删除、复制链接、二维码、导出 YAML、修改密码）；
- 管理自己的 TCP/UDP 中转规则；
- 查看每个节点的上下行流量；
- 配额耗尽后所有节点自动停用；配额恢复后自动恢复；
- 总开关暂停时，租户面板自身及其节点进程都不会运行。

租户面板默认在全新安装时处于**暂停（OFF）**状态，需要在主面板中打开总开关后使用。

## 流量统计

- 主面板后台线程持续采集 Xray 统计 API 和 Hysteria2 traffic-stats API；
- 用户流量、节点流量、中转流量分别持久化到 JSON 文件；
- 租户总流量按所有节点和中转累计，超过配额自动禁用；
- 采集进程与 Web 请求分离，页面刷新不会阻塞流量查询；
- 多个进程写入同一统计文件时使用文件锁保护。

## 隔离与安全

- **独立进程**：每个租户的 VLESS/Xray 和 Hysteria2 节点运行在独立的 systemd 单元中（`huilang-limit-xray@<tenant>`、`huilang-limit-hysteria@<node>`）；
- **非 root 租户 Web**：Limit 面板以 `limitpanel` 用户运行，不能直接操作系统服务或读取主面板目录；
- **受限 root helper**：`huilang-limit-helper` 只接受白名单内的单元名和租户端口范围，通过 Unix socket 提供 systemctl、ufw 和 iptables 重定向操作；
- **敏感文件权限**：主 Xray 配置（REALITY 私钥、UUID）为 `0640 root:xrayconf`，Hysteria2 证书为 `0640 root:hy2main`；
- **凭据安全**：主面板登录密码使用 PBKDF2 哈希存储，随机生成，没有默认密码；认证文件丢失时拒绝登录，而不是回退到固定账号；
- **自动证书**：面板 HTTPS 使用 Let's Encrypt 证书；自动证书步骤会访问 Let's Encrypt，并在需要时从 acme.sh 官方仓库下载客户端；
- **无遥测**：面板代码不包含统计、遥测或上报逻辑；安装脚本会访问 IP 探测服务、依赖下载源和 Let's Encrypt，但不会上传面板密码、节点配置或流量数据；
- **防火墙快照**：开机时恢复静态 IPv4/IPv6 防火墙规则，减少重启后策略丢失的风险。

## 网络与兼容

- 生成的分享链接/二维码/Clash-YAML 使用服务器公网 IPv4 地址；
- 所有租户面板端口由 iptables 重定向到同一个共享 base 端口，只需放行 base 端口；
- 租户的虚拟端口、VLESS 节点端口和中转端口各不相同，自动避免冲突；
- 安装脚本会检测并拒绝启用了原生 `nftables.service` 的系统，要求使用 `iptables` / `ip6tables` 并支持网络命名空间。

## 安装

### 环境要求

- Debian/Ubuntu，root 权限，systemd；
- 至少 1 核，建议 1 GB 以上内存；
- 一个公网 IPv4 地址（自动证书需要）；
- 能访问 GitHub、PyPI、系统软件源和 Let's Encrypt；
- 云安全组/防火墙放行：`80/tcp`（证书申请与续期）、`443/tcp`、`443/udp`、面板随机端口、租户节点端口；
- 内核支持网络命名空间和 `iptables` / `ip6tables`。

### 一键安装

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/wwpanni/huilang/main/install.sh)
```

安装脚本会：

1. 安装 Xray-core、Hysteria2、Python 依赖和 systemd 服务；
2. 生成随机面板端口、随机路径、随机用户名和密码；
3. 安装主面板和 Limit 多租户面板；
4. 自动申请 Let's Encrypt IP 证书（需要 `80/tcp`）；
5. 安装自动续期定时器和防火墙快照服务；
6. 打印面板地址、用户名、密码和证书状态。

首次登录后建议：

1. 点击右上角 **「修改账号」**，把随机用户名/密码改成自己记得住的；
2. 在面板的「防火墙」卡片中把面板端口限制为自己的固定 IP；
3. 如果需要多租户，打开 Limit 总开关并创建租户；
4. 检查证书是否自动申请成功。

完整部署、更新、卸载和证书排错步骤见 [DEPLOY.md](DEPLOY.md)。

### 可选配置

- `HUILANG_ACME_EMAIL`：Let's Encrypt 账户邮箱，默认 `admin@huilang.me`；
- `HUILANG_AUTO_CERT=0`：跳过自动证书申请，继续使用自签证书；
- `HUILANG_MASQ=<域名>`：指定 REALITY 伪装目标 / Hysteria2 SNI。

### 更新与卸载

```bash
# 更新（保留节点、用户、租户、端口、路径、凭据）
huilang

# 卸载
bash <(curl -fsSL https://raw.githubusercontent.com/wwpanni/huilang/main/install.sh) uninstall
```

如果尚未发布到 GitHub，也可以直接上传源码后本地安装，步骤见 [DEPLOY.md](DEPLOY.md)。

## 适用场景

- 自建代理服务，需要把一台 VPS 分成多个独立用户；
- 需要把流量/节点按租户隔离，避免一个用户的环境影响其他人；
- 需要一个带网页管理界面、而不是纯配置文件的 Xray/Hysteria2 面板。

## 许可与来源

本项目基于 [Hive](https://github.com/sebastian7577/hive)（MIT 许可）改名并二次开发；原始版权声明保留在 [LICENSE](LICENSE)。HuiLang 的修改与新增功能同样以 MIT 许可发布。
