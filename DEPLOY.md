# HuiLang VPS 部署步骤

本文说明如何把 HuiLang 部署到一台全新的 Debian/Ubuntu VPS。安装脚本会安装并配置：

- Xray-core（VLESS/REALITY，默认 443）
- Hysteria2（默认 443/UDP）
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
  - `443/tcp`、`443/udp`；
  - 安装输出里的主面板端口；
  - 租户节点端口（后端会自动调整 ufw，但云安全组需要你自行放行）。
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
- 证书申请失败时不会中断安装：面板继续使用自签证书，安装输出会打印失败原因。最常见的原因是云安全组没有放行 `80/tcp`，或系统里有其他程序占用了 80 端口。日志在 `/var/log/huilang-cert-issue.log`。
- 申请成功后，**请保持 80/tcp 对公网可访问**；如果关闭 80，证书到期后将无法自动续期，浏览器会重新提示证书不受信任。ufw 中的 `80/tcp` 规则由 installer 自动添加（如果 ufw 已启用）。

## 4. 安装后检查

```bash
# 核心单元
systemctl is-active xray huilang-main huilang-limit-helper huilang-firewall.service
systemctl is-active huilang-hysteria@hy2-443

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
3. 确认状态卡片正常，VLESS/Hysteria2 节点存在；
4. 在主面板添加用户/节点；需要多租户时再打开 Limit 总开关、创建租户；
5. 尽快在「安全 → 防火墙」中把面板端口限制为自己的 IP。

## 5. 更新与卸载

已有 HuiLang 安装可以原地更新，**不要先卸载**。更新会重启面板和部分节点服务，建议在低峰期操作。以 root 登录 VPS，先创建服务器快照，或备份面板数据、节点配置和服务定义：

```bash
(
  umask 077
  tar -czf "/root/huilang-backup-$(date +%Y%m%d-%H%M%S).tar.gz" -C / \
    opt/huilang usr/local/etc/xray etc/hysteria etc/systemd/system
)
```

备份中包含密钥和账号信息，请勿上传到 GitHub。确认备份成功后，以下更新方式**任选一种**：

**更新到 GitHub `main` 分支的最新代码**（先确认改动已推送到 `main`）：

```bash
huilang
```

**更新到指定版本**（仅在 GitHub 已创建对应标签时可用，修改页面版本号不会自动创建标签）：

```bash
huilang v1.1.6
```

如果提示 `huilang: command not found`，可重新运行[一键安装命令](#2-方式-a发布到-github-后一键安装)更新到 `main`。更新完成后执行 `systemctl is-active huilang-main xray`，两项都应显示 `active`。如已开启 Limit，再检查 `systemctl is-active huilang-limit`。刷新原面板地址，确认版本号和用户、节点、流量数据。

**验证 Limit 租户登录**：如已开启 Limit，执行 `systemctl is-active huilang-limit huilang-limit-helper`，两项都应显示 `active`。在主面板的「Limit 租户管理」中点击已有租户的端口号，再用「复制地址」在新窗口打开。两种方式应进入同一 HTTPS 登录页，无需重建租户。

- 如果显示端口同步未确认，说明租户变更已保存。稍后再试，仍失败可查看 `journalctl -u huilang-limit -u huilang-limit-helper -n 50 --no-pager`。
- 如果连接超时，核对链接里的主机名或 IPv4 地址以及云安全组。云安全组收到的是链接中的租户 TCP 端口，而不是服务器内部重定向后的共享端口。只允许需要的来源和端口，不要开放整个端口段。
- 如果浏览器提示证书错误，核对证书是否有效并覆盖链接中的地址。请勿忽略证书警告后输入密码。

**验证侧边栏和计划任务**：主面板应显示「计划任务」与「安全」菜单。执行：

```bash
systemctl is-active huilang-tasks.timer
systemctl list-timers --all huilang-tasks.timer
```

计时器应为 `active`。后台服务是单次运行模式（oneshot），空闲时显示 `inactive` 正常。任务与最近 100 条结果保存在 `/opt/huilang/main/panel_tasks.sqlite3`，请一并备份。若任务未执行，可检查 `journalctl -u huilang-tasks.service -n 50 --no-pager`。

**按需安装 Fail2ban**：通过「计划任务 → 一键安装 Fail2ban」确认操作，等待任务完成，再检查「安全 → Fail2ban」中实际启用的防护规则。无需预先安装。系统需要能够访问 apt 软件源；无 `auth.log` 且默认 sshd 找不到日志时，安装任务会尝试配置 systemd 日志源，不覆盖自定义设置。失败时检查执行记录、`systemctl status fail2ban` 和 `fail2ban-client status`。卸载 HuiLang 不会卸载 Fail2ban 或清除其配置。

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
