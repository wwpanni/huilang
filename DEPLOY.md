# HuiLang VPS 部署步骤

本文说明如何把 HuiLang 部署到一台全新的 Debian/Ubuntu VPS。安装脚本会安装并配置：

- Xray-core（VLESS-REALITY，初始只有本机统计接口）
- Hysteria2（公共引擎、证书和服务模板，初始没有节点实例）
- 主面板 `huilang-main`（root 运行，随机端口 + 随机路径）
- 多租户（Limit）面板 `huilang-limit`（非 root 用户 `limitpanel`）
- 防火墙快照服务 `huilang-firewall.service`
- 面板 HTTPS 证书：自动申请 Let's Encrypt IP 证书，并通过 `huilang-cert-renew.timer` 自动续期
- 命令 `huilang`（更新/卸载入口）

> 这是基于 Hive v1.1.3 改名而来的 HuiLang 分支。**请只在全新系统上安装**；如果机器上已有旧版 Hive，请先运行旧版的卸载命令或重置系统，避免旧单元继续占用端口。

## 1. 准备

- 全新 Debian 11+/Ubuntu 20.04+，root 权限，systemd。
- 至少 1 核 / 512 MB 内存（建议 1 GB 以上）。
- 能访问 GitHub、PyPI、系统软件源和 Let's Encrypt（安装时要下载 Xray、Hysteria2、acme.sh、Python 依赖并申请证书）。
- 云厂商安全组/防火墙放行：
  - SSH 端口；
  - `80/tcp`（Let's Encrypt HTTP-01 验证和后续自动续期都需要；没有这个端口时会退回自签证书）；
  - 安装输出里的主面板端口；
  - 启用 Limit 后，为各租户授权来源放行其实际登录入口 TCP 端口，而非共享端口；
  - 创建节点后按需放行实际监听端口。无需预开 `443` 或整段租户端口。面板只管理本机 UFW，不会修改云安全组。
- 内核支持网络命名空间（`unshare --net`），系统使用 `iptables`/`ip6tables`；不要启用原生的 `nftables.service`（脚本会检测并拒绝）。
- 把代码放到你的 GitHub 仓库 `wwpanni/huilang` 的 `main` 分支，或者按下面“方式 B”直接上传源码。

## 2. 方式 A：发布到 GitHub 后一键安装

先在 GitHub 创建公开仓库 `wwpanni/huilang`，把本目录推到 `main` 分支：

```bash
git init
git add .
git commit -m "HuiLang"
git branch -M main
git remote add origin git@github.com:wwpanni/huilang.git
git push -u origin main
```

然后登录 VPS 执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/wwpanni/huilang/main/install.sh)
```

全新安装时如果终端可交互，会依次提示：

- 面板用户名：留空随机生成；
- 面板密码：至少 8 位，输入时不显示；留空随机生成；
- 面板登录路径：一个路径段（例如 `/panel`），留空随机生成；
- 面板端口：1024-65535，留空随机生成；80、443、9999、10085、10185-10999 为保留端口，已被占用的端口会被拒绝。

更新已有安装时会保留原来的用户名、密码、路径和端口，不会重复询问；非交互环境自动使用随机值。

安装完成后终端会打印主面板的 `https://<IP>:<端口><随机路径>/login`、用户名和密码。安装器会自动为服务器公网 IP 申请 Let's Encrypt 证书（约 6 天有效，自动续期）；Let's Encrypt 账户邮箱默认使用 `admin@huilang.me`，可用 `HUILANG_ACME_EMAIL` 覆盖。证书申请成功后，浏览器不会再提示自签证书警告；如果申请失败（例如 80 端口不可达），面板保留自签证书并会打印警告。

## 3. 方式 B：还没推 GitHub 时，直接上传源码安装

把整个 `huilang` 目录上传到 VPS（例如 `/root/huilang`），然后执行：

```bash
apt-get update
apt-get install -y curl tar ca-certificates

cd /root/huilang
bash recovery/install.sh --preflight
bash deploy.sh
bash limit/deploy-limit.sh
bash tls/setup.sh
bash recovery/install.sh
```

这几步的作用和 `install.sh` 完全一致，只是不下载 GitHub 压缩包。之后如果仓库已发布，可以补装 `huilang` 更新命令：

```bash
cat > /usr/local/bin/huilang <<'EOF'
#!/bin/bash
exec bash <(curl -fsSL https://raw.githubusercontent.com/wwpanni/huilang/main/install.sh) "$@"
EOF
chmod +x /usr/local/bin/huilang
```

如果仓库暂时没有发布，后续更新就重新上传新源码并重复上面的五条 `bash` 命令；已有节点、用户、租户、面板端口、路径和凭据都会保留。

### 证书申请说明

- 默认使用 Let's Encrypt 的 **IP 证书**（不需要域名），由 acme.sh 通过 HTTP-01 申请，有效期约 160 小时（约 6.6 天），由 `huilang-cert-renew.timer` 每 6 小时检查并自动续期。
- Let's Encrypt 账户邮箱默认使用 `admin@huilang.me`。需要更换时可以预先设置环境变量（会同时用于安装和后续续期）：

  ```bash
  HUILANG_ACME_EMAIL=you@example.com bash tls/setup.sh
  ```

- 如果暂时不想申请证书，可用 `HUILANG_AUTO_CERT=0` 跳过（面板继续使用自签证书）。跳过后可随时重新运行 `bash tls/setup.sh`。
- 证书申请失败时不会中断安装：面板继续使用自签证书，安装输出会打印失败原因。最常见的原因是云安全组没有放行 `80/tcp`，或系统里有其他程序占用了 80 端口。日志在 `/var/log/huilang/huilang-cert-issue.log`，旧版的 `/var/log/huilang-cert-issue.log` 只统计、不移动或删除。
- 申请成功后，**请保持 80/tcp 对公网可访问**；如果关闭 80，证书到期后将无法自动续期，浏览器会重新提示证书不受信任。ufw 中的 `80/tcp` 规则由 installer 自动添加（如果 ufw 已启用）。

## 4. 安装后检查

```bash
# 核心单元
systemctl is-active xray huilang-main huilang-limit-helper huilang-firewall.service
# 仅查看已创建的实例；全新安装没有输出是正常的
systemctl list-units --all 'huilang-hysteria@*.service'

# Limit 面板默认暂停，需要到主面板打开“limit 总开关”
systemctl is-active huilang-limit || true

# 防火墙与监听端口
ufw status verbose
ss -lntup

# 面板证书与自动续期定时器
systemctl is-active huilang-cert-renew.timer
systemctl list-timers --all | grep huilang-cert
openssl x509 -in /opt/huilang/main/tls.crt -noout -issuer -enddate
```

然后：

1. 打开主面板地址，用安装输出里的用户名/密码登录；
2. 登录后可在右上角「修改账号」中修改登录用户名和密码（只改一项时，另一项留空即可）；
3. 先在「安全 → 防火墙」中确认自己的管理 IP 可以访问，再按需限制面板端口；
4. 全新安装时，默认没有节点或代理用户。「节点管理 → VLESS-REALITY / Hysteria2 → 安装节点」后，在「用户管理」创建并绑定用户。Hysteria2 在绑定首位可用用户前显示「待绑定用户」；
5. 需要多租户时，开启「租户」总开关，点击「创建租户」，按有效期设置每月配额或不限时总配额，并勾选允许创建的协议。租户登录后直接在首页安装获准的节点，不需要单独绑定用户。

**验证节点授权与防火墙**：新租户默认没有新增权限。可先只选 Hysteria2，确认空租户首页只显示流量和 Hysteria2；然后用「创建权限」修改并刷新租户首页。旧租户保留原有权限。撤销权限只阻止新增，不停用或删除已有节点。

在「安全 → 防火墙 → 开放端口」或 `ufw status numbered` 核对节点备注和创建者。VLESS-REALITY 放行 TCP，Hysteria2 放行 UDP。自动规则面向所有来源；如要限制来源，请先核对云安全组。已有手动端口规则不会自动放宽。主面板如提示 UFW 同步失败，节点可能已经保存，请不要重复创建；租户安装失败会尝试回滚。删除节点后请检查手动修改的规则和云安全组。

## 5. 更新与卸载

> **升级前检查：端口转发已下线。** 若仍在使用旧版 TCP/UDP 中转，请先迁移业务。完整升级会停用面板生成的中转监听，不影响租户登录入口的内部重定向。主面板保留原规则清单，租户旧规则在写入数据时归档，已计入本期的用量保留至正常重置。升级后核对「安全 → 防火墙」中的监听端口及放行规则。只自动撤回可确认归属的托管规则；租户侧在服务启动同步时处理。手动规则、改过备注的规则及云安全组需自行检查。

已有 HuiLang 安装可以原地更新，**不要先卸载**。更新会重启面板和部分节点服务，建议在低峰期操作。以 root 登录 VPS，先创建服务器快照，或备份面板数据、节点配置和服务定义：

```bash
(
  umask 077
  tar -czf "/root/huilang-backup-$(date +%Y%m%d-%H%M%S).tar.gz" -C / \
    opt/huilang usr/local/etc/xray etc/hysteria etc/systemd/system
)
```

备份中包含密钥和账号信息，请勿上传到 GitHub。确认备份成功后，以下更新方式**任选一种**：

**通过主面板更新到 GitHub 最新正式版**（已支持在线更新的版本）：

1. 登录管理端，点击右上角版本号。面板打开时会检查正式版，页面保持可见时每小时再检查一次。仅比本机新且尚未查看的版本显示小黄点。已读状态保存在服务器上，选择「暂不更新」后仍可随时点版本号查看。
2. 核对当前版本、最新正式版和更新日志。点击「立即更新」并再次确认后，后台服务才会执行。若正式版缺少可校验的 ZIP，或确认后发布说明、版本或安装包有变化，不会继续安装。可稍后点击「重新检查」。
3. 更新期间不要重复操作或同时运行命令行安装。面板短暂断开时会尝试重连；完成后点击「刷新面板」。如未恢复，先通过 SSH 执行 `systemctl status huilang-update.service huilang-main.service` 并核对版本。安装中途失败不会自动回滚。

此功能仅供管理员使用，不会自动安装。若版本号不可点击，先用下面的命令升级到包含此功能的版本。仅推送 `main` 或创建标签不会触发小黄点。

**更新到 GitHub `main` 分支的最新代码**（先确认改动已推送到 `main`）：

```bash
huilang
```

**更新到指定版本**（仅在 GitHub 已创建对应标签时可用，修改页面版本号不会自动创建标签）：

```bash
huilang v1.1.10
```

如果提示 `huilang: command not found`，可重新运行[一键安装命令](#2-方式-a发布到-github-后一键安装)更新到 `main`。更新完成后执行 `systemctl is-active huilang-main xray`，两项都应显示 `active`。如已开启 Limit，再检查 `systemctl is-active huilang-limit`。刷新原面板地址，确认版本号和用户、节点、流量数据。

**验证流量统计**：主面板和租户面板须配套更新，不能只替换一个程序。新装和升级都按上传加下载统计，网卡流量不参与扣额。到「租户 → 调整配额」核对已用量和配额，无需重置历史流量。「流量统计」中的采集间隔保存在 `/opt/huilang/billing.json`，默认 5 秒。租户服务开机先核对持久化配额，再启动符合条件的实例；不要手动启用各租户实例的独立自启。

**验证租户有效期**：先核对服务器时钟。未设置期限的旧租户保持不限时，无需重建。可为测试租户指定几分钟后的到期时间（北京时间 UTC+8），确认到期后仍能登录查看，不能新增或恢复节点，原订阅返回 404。节点在后台采集同步时停用，非秒级硬切断；服务异常可能延迟。选择「调整配额 → 不限时」或续期后，仅有剩余流量且原本启用的服务会恢复。租户总开关关闭期间，有效期仍按实际时间计算。

**验证每月重置**：创建 3、6 或 12 个月的测试租户，确认月配额、下次重置和最终到期时间。每月按开通日同一时刻重置，短月取月底，之后回到原日期。升级前已设期限但未记录月周期的租户保留本期用量，以首次预付切换时间（没有则用到期时间）的日和时刻推算下一次月重置。不限时租户不自动重置。

**验证提前续费**：给有少量用量的测试租户设置几分钟后的到期时间，再选择「续期 3 个月 → 流量到期自动重置」，填入不同的月配额。两端应显示原到期时间为下次重置时间，本期配额不变。到时后台在首轮采集时切换配额、清零用量，并显示一个月后的下次重置时间。无需打开页面或额外创建计划任务。离线期间错过多个月份时只恢复最近一个月的配额，不叠加，也不会越过最终到期时间恢复服务。旧版表单未提交续期流量选项时保留当前用量，升级后请刷新管理页面。

**验证变更下期配额**：在上面的重置时间到来前，选择「调整配额 → 保持原有效期」，仅修改「重置后流量」并保存。确认两端的下期额度同步变化，本期已用量、剩余量、重置时间和到期时间不变。到时按新额度重置，不累加本期余量。

**验证流量立刻重置**：仅用测试租户操作。提前续费后再选「续期 3 个月 → 流量立刻重置」。先取消确认，检查原安排未变；再次保存并确认，检查两端的已用流量清零、配额立即更新，下次重置和到期时间分别为保存时刻后 1 个月和 3 个月。原预付套餐不再生效，原剩余时长不结转。列表中的独立「重置」按钮仍只清零用量，不改变有效期。

主面板累计数据升级为分用户和节点的账本。更新程序在首次迁移前保留一份 `/opt/huilang/main/traffic_totals.pre-billing.json`，不代替整机备份。回退旧版需停止写入并配套还原升级前的主面板账本、租户数据和服务配置，不能让旧版直接写新账本。还原快照会丢失快照之后的用量。

**验证租户登录**：如已开启租户服务，执行 `systemctl is-active huilang-limit huilang-limit-helper`，两项都应显示 `active`。在主面板的「租户」中点击已有租户的端口号，再用「复制地址」在新窗口打开。两种方式应进入同一 HTTPS 登录页，无需重建租户。

- 如果显示端口同步未确认，说明租户变更已保存。稍后再试，仍失败可查看 `journalctl -u huilang-limit -u huilang-limit-helper -n 50 --no-pager`。
- 「租户」中的入口端口下方应显示指向共享端口的箭头。如果没有 UFW 放行规则，点击「设置放行策略」。例如浏览器访问 `44768`，本机重定向到 `59310` 后才进入 UFW 入站过滤，所以只放行 `44768` 通常无效。两个端口均为示例，实际值见面板。
- 如果连接超时，核对链接里的主机名或 IPv4 地址以及云安全组。云安全组收到的是链接中的租户 TCP 端口，而不是服务器内部重定向后的共享端口。只允许需要的来源和端口，不要开放整个端口段。
- 如果浏览器提示证书错误，核对证书是否有效并覆盖链接中的地址。请勿忽略证书警告后输入密码。

**Limit 共享端口策略**：新装不再直接对所有来源放行共享端口。升级保留普通规则，不自动扩大访问范围。开启总开关只检查，放行需管理员确认。

- 仅支持本项目标准 IPv4 入口（40000–49999）及共享端口（50000–60000）。选择「仅租户入口转发」后，直连共享端口会被拦截；指定来源时，只接受一个 IPv4 地址或规范 CIDR 网段。若多个租户的公网来源不同，先确认策略涵盖所有授权来源；选择「所有 IPv4 来源」会扩大入口的访问范围，务必核对云安全组。
- 面板在 `/etc/ufw/after.rules` 的 `filter` 表中追加带标记的托管段，不覆盖普通 UFW 规则。专用策略拦截直接入站，允许符合条件的重定向流量，已有拒绝规则仍可能阻止连接。普通放行规则匹配、转发映射和实际公网连通是不同的检查，请用授权客户端验证。
- UFW 重置可能删除托管段。发现失配时，核对来源再重新应用。撤销专用策略后原有 UFW 规则仍在，可能恢复直连或导致无法登录；卸载 HuiLang 会先尝试撤销专用策略。更改前请保留可用 SSH 会话和云控制台访问，并备份 `/etc/ufw`。

**验证侧边栏和计划任务**：主面板应显示「计划任务」与「安全」菜单。执行：

```bash
systemctl is-active huilang-tasks.timer
systemctl list-timers --all huilang-tasks.timer
```

计时器应为 `active`。后台服务是单次运行模式（oneshot），空闲时显示 `inactive` 正常。任务与最近 100 条结果保存在 `/opt/huilang/main/panel_tasks.sqlite3`，请一并备份。若任务未执行，可检查 `journalctl -u huilang-tasks.service -n 50 --no-pager`。

**验证磁盘管理**：部署会启用独立的每小时维护定时器（随机延迟最多 5 分钟，关机期间错过会补跑）。只处理过期登录记录、符合面板命名和锁检查的临时文件、专用证书申请日志。请先备份，再升级整套主面板、租户面板及定时器，勿只复制网页。检查状态无需手动启动清理服务：

```bash
systemctl list-timers --all huilang-maintenance.timer
journalctl -u huilang-maintenance.service -n 30 --no-pager
```

在「系统管理 → 磁盘清理」扫描，对照 `df -h` 与 `df -i`。策略和历史分别保存在 `/opt/huilang/main/disk-policy.json`、`/opt/huilang/main/disk-history.json`，未保存策略或没有维护结果时可不存在。自动检查无变化时不追加历史。额外计划任务可独立暂停；暂停它们**不会**关闭每小时基础维护或登录时的过期检查。

维护不修改系统日志轮转或 APT 缓存，也不撤销旧版本已经写入的 journald 设置。若登录记录异常，登录会返回 503 而不是跳过锁定；请检查主面板和租户数据目录中 `login_lock.json` 和同名 `.lock` 文件的所有者、权限及记录格式，保留原文件排查，不要直接清空。证书申请期间无法同时轮转，待下次检查即可。

**按需安装 Fail2ban**：通过「计划任务 → 一键安装 Fail2ban」确认操作，等待任务完成，再检查「安全 → Fail2ban」中实际启用的防护规则。无需预先安装。系统需要能够访问 apt 软件源；无 `auth.log` 且默认 sshd 找不到日志时，安装任务会尝试配置 systemd 日志源，不覆盖自定义设置。失败时检查执行记录、`systemctl status fail2ban` 和 `fail2ban-client status`。卸载 HuiLang 不会卸载 Fail2ban 或清除其配置。

**编辑或卸载 Fail2ban**：修改前备份 `/etc/fail2ban`。「防护配置」按磁盘配置读取，变更写入 `/etc/fail2ban/jail.d/zz-huilang.local`，不修改发行版主配置。全局设置会影响所有继承该值的 Jail。白名单支持 IP/CIDR，会显示规范网段；如 `127.0.0.1/8` 显示为 `127.0.0.0/8`。特殊表达式、同名手工文件或并发改动可能需要先人工核对。保存时自动执行配置检查，运行中才重载；若提示回滚未确认，请先核对原配置、`fail2ban-client -t` 和服务状态。卸载要单独在计划任务中确认，仅移除由 dpkg 管理的 `fail2ban` 包，不清理配置或依赖。

**验证访问日志与归属地**：从授权客户端完成一次登录，再到「安全 → 访问日志」按来源查询。可查看 SSH 登录、主面板和租户面板登录及退出。仅打开登录页不会产生记录。面板不再查询 UFW 事件，不清除既有系统日志，也不改变防火墙或 Fail2ban 的防护设置。systemd journal 的保留时间、轮转和限速遵循主机策略。请按当地法规管理 IP 日志并限制管理员访问。

安装器尝试安装 `geoip-database`、`python3-geoip`、`python3-maxminddb` 和中文地名所需的 `python3-babel`、`iso-codes`。默认国家库不能提供省市；如需城市级信息，请将合法取得的 `GeoLite2-City.mmdb` 放到 `/usr/share/GeoIP/`（由 root 管理）。下次查询对每个 IP 依次尝试城市库、同目录下的 `GeoLite2-Country.mmdb`、发行版 GeoIP 库。优先使用数据库自带的中文地名，国家和省州也可按 ISO 代码翻译。数据不全时只显示可确认的层级，不向第三方接口发送访客 IP。

**验证用户订阅**：用客户端能访问且证书可信的 HTTPS 地址登录主面板，在「用户管理 → 复制订阅」创建测试订阅。订阅链接使用当前主面板的域名和端口，路径为 `/sub/<令牌>`，不含面板私有登录路径。客户端需能访问该路径；若主面板有 IP 白名单，请保留管理入口限制，不要为订阅直接开放整个管理端口。使用反向代理时需单独转发此路径、禁用缓存，并避免在访问日志中保存令牌。节点地址取自 `/opt/huilang/main/server_ip`，应为有效的 IPv4 或域名。

订阅授权随用户保存，签名依赖 `/opt/huilang/main/secret_key`，请与用户数据一起安全备份。撤销后刷新应返回 404；用户暂停或没有可用节点时也返回 404。更换签名密钥后需重新复制订阅地址。请勿将完整订阅链接贴入工单或截图。

**验证租户订阅**：通过租户自己的 HTTPS 入口登录，在「流量配额 → 复制订阅」测试。订阅沿用该入口的域名和端口，使用独立的 `/sub/<令牌>` 路径，不含登录路径。反向代理需保留原始 Host 及租户端口，并禁用该路径的缓存和 URL 日志。客户端须能通过现有租户来源限制，且信任入口证书；不要为此开放共享端口。节点地址来自 `/opt/huilang/limit/server_ip`。授权随租户数据保存，签名使用 `/opt/huilang/limit/secret_key`，请一起安全备份。可用两个测试租户分别验证：同一链接在另一个租户端口应返回 404，撤销后两种格式均应返回 404。

**卸载（会删除面板目录和租户数据，更新时请勿执行）**：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/wwpanni/huilang/main/install.sh) uninstall
```

本地源码安装时也可以直接执行 `bash install.sh uninstall`。

## 6. 安全注意事项

- 本副本已经修复两个上游细节：
  - `panel_auth.json` 缺失时不再回退到 `admin/admin`，而是拒绝登录；更新时如果该文件缺失，安装器会生成并打印新的随机凭据。
  - Limit 面板运行时不再调用 `api.ipify.org`；公网 IP 由安装器写入 `/opt/huilang/limit/server_ip`。
- 自动申请证书会从 `https://raw.githubusercontent.com/acmesh-official/acme.sh/master/acme.sh` 下载 acme.sh（未固定版本哈希），并访问 Let's Encrypt（ACME + HTTP-01 的 80 端口）；之后 `huilang-cert-renew.timer` 也会定期访问 Let's Encrypt 续期。
- 安装脚本仍会访问 `api.ipify.org`、`ipv4.icanhazip.com`、`ifconfig.me` 来探测公网 IP，并从 GitHub/PyPI/系统软件源下载依赖；这些服务会看到 VPS 的公网 IP，但脚本不会上传面板密码、节点配置或流量数据。
- 主面板以 root 运行，并可以管理系统服务和防火墙，请务必使用强密码、限制面板端口的来源 IP，并保护好 `/opt/huilang/main/panel_auth.json`。
- 建议定期备份：`/opt/huilang`、`/usr/local/etc/xray`、`/etc/hysteria`、`/etc/systemd/system/huilang-*`。
- Xray 通过官方 `XTLS/Xray-install` 脚本安装（脚本本身未固定版本哈希）；Python 依赖 `flask`/`gunicorn` 也未固定版本。Hysteria2 v2.13.0 的二进制在脚本内固定了 SHA256，并已与官方 release 资产摘要核对一致。追求最高可复现性时，建议自行固定这些上游版本。

## 7. 许可与来源

本项目基于 [Hive](https://github.com/sebastian7577/hive)（MIT）改名/改写，原始版权声明保留在 `LICENSE` 中，并补充了本分支的版权声明。
