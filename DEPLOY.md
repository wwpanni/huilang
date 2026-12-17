# HuiLang VPS 部署步骤

本文说明如何把 HuiLang 部署到一台全新的 Debian/Ubuntu VPS。安装脚本会安装并配置：

- Xray-core（VLESS/REALITY，默认 443）
- Hysteria2（默认 443/UDP）
- 主面板 `huilang-main`（root 运行，随机端口 + 随机路径）
- 多租户（Limit）面板 `huilang-limit`（非 root 用户 `limitpanel`）
- 防火墙快照服务 `huilang-firewall.service`
- 命令 `huilang`（更新/卸载入口）

> 这是基于 Hive v1.1.3 改名而来的 HuiLang 分支。**请只在全新系统上安装**；如果机器上已有旧版 Hive，请先运行旧版的卸载命令或重置系统，避免旧单元继续占用端口。

## 1. 准备

- 全新 Debian 11+/Ubuntu 20.04+，root 权限，systemd。
- 至少 1 核 / 512 MB 内存（建议 1 GB 以上）。
- 能访问 GitHub、PyPI 和系统软件源（安装时要下载 Xray、Hysteria2、Python 依赖）。
- 云厂商安全组/防火墙放行：
  - SSH 端口；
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

安装完成后终端会打印主面板的 `https://<IP>:<端口><随机路径>/login`、用户名和密码。证书是自签的，浏览器第一次访问会提示不受信任，这是预期行为。

## 3. 方式 B：还没推 GitHub 时，直接上传源码安装

把整个 `huilang` 目录上传到 VPS（例如 `/root/huilang`），然后执行：

```bash
apt-get update
apt-get install -y curl tar ca-certificates

cd /root/huilang
bash recovery/install.sh --preflight
bash deploy.sh
bash limit/deploy-limit.sh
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

如果仓库暂时没有发布，后续更新就重新上传新源码并重复上面的四条 `bash` 命令；已有节点、用户、租户、面板端口、路径和凭据都会保留。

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
```

然后：

1. 打开主面板地址，用安装输出里的用户名/密码登录；
2. 确认状态卡片正常，VLESS/Hysteria2 节点存在；
3. 在主面板添加用户/节点；需要多租户时再打开 Limit 总开关、创建租户；
4. 尽快在防火墙卡片中把面板端口限制为自己的 IP。

## 5. 更新与卸载

已安装并推送仓库后，更新只需：

```bash
huilang
```

指定版本（需要仓库里存在对应 tag）：

```bash
huilang v1.1.3
```

卸载：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/wwpanni/huilang/main/install.sh) uninstall
```

本地源码安装时也可以直接执行 `bash install.sh uninstall`。

## 6. 安全注意事项

- 本副本已经修复两个上游细节：
  - `panel_auth.json` 缺失时不再回退到 `admin/admin`，而是拒绝登录；更新时如果该文件缺失，安装器会生成并打印新的随机凭据。
  - Limit 面板运行时不再调用 `api.ipify.org`；公网 IP 由安装器写入 `/opt/huilang/limit/server_ip`。
- 安装脚本仍会访问 `api.ipify.org`、`ipv4.icanhazip.com`、`ifconfig.me` 来探测公网 IP，并从 GitHub/PyPI/系统软件源下载依赖；这些服务会看到 VPS 的公网 IP，但脚本不会上传面板密码、节点配置或流量数据。
- 主面板以 root 运行，并可以管理系统服务和防火墙，请务必使用强密码、限制面板端口的来源 IP，并保护好 `/opt/huilang/main/panel_auth.json`。
- 建议定期备份：`/opt/huilang`、`/usr/local/etc/xray`、`/etc/hysteria`、`/etc/systemd/system/huilang-*`。
- Xray 通过官方 `XTLS/Xray-install` 脚本安装（脚本本身未固定版本哈希）；Python 依赖 `flask`/`gunicorn` 也未固定版本。Hysteria2 v2.13.0 的二进制在脚本内固定了 SHA256，并已与官方 release 资产摘要核对一致。追求最高可复现性时，建议自行固定这些上游版本。

## 7. 许可与来源

本项目基于 [Hive](https://github.com/sebastian7577/hive)（MIT）改名/改写，原始版权声明保留在 `LICENSE` 中，并补充了本分支的版权声明。
