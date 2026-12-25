# fscc

`fscc` 在 macOS 上让 Claude Code 通过指定的 SSH 或 SOCKS5 节点联网。代理失效时拒绝直连。每次启动只限制本次前台会话及子进程，保留原有 Claude 登录信息和系统代理设置。

**从 0.4.0 起，`fscc server deploy` 默认在 VPS 部署两项独立服务。** SSH 节点供 Claude Code 使用。Shadowsocks（SS）供 Surge 和小火箭（Shadowrocket）使用，首次默认监听 **TCP 和 UDP 8388**。只需要 SSH 时请加 `--ssh-only`。程序不会自动修改 Surge 配置。

[下载 Linux 单文件](https://github.com/fusionseek/fscc/releases/download/v0.6.1/fscc) · [核对 SHA-256](https://github.com/fusionseek/fscc/releases/download/v0.6.1/SHA256SUMS) · [查看服务端源码](deploy-server.py)

| 目标 | 从这里开始 |
| --- | --- |
| 在 Mac 上管理自己的 VPS | [安装 Mac 客户端](#在-mac-上安装)，然后[远程部署](#从-mac-远程部署) |
| 在 VPS 控制台部署 | [下载 Linux 单文件](#在-linux-vps-上直接部署) |
| 已有 SSH 节点，给 Surge 或小火箭补装 SS | [单独部署和管理 Shadowsocks](#单独部署和管理-shadowsocks) |
| 已有 SOCKS5 代理 | [直接添加节点](#使用普通-socks5-节点) |

**从 0.4.0 至 0.6.0 升级的 VPS 请修复一次 Shadowsocks 出站规则。** 如果节点显示在线，但多个 HTTPS 网站出现 `ERR_SSL_PROTOCOL_ERROR` 或连接刚建立就断开，请[升级 VPS 上的 Linux 单文件](#在-linux-vps-上直接部署)后以 root 身份运行以下命令。

```bash
fscc server ss repair
fscc server ss status
```

旧版的 `::ffff:0:0/96` 规则与 [shadowsocks-rust 的 IPv4 映射匹配](https://github.com/shadowsocks/shadowsocks-rust/blob/v1.25.0/crates/shadowsocks-service/src/acl/mod.rs#L110-L130) 叠加，导致所有 IPv4 目标和部分域名都被拒绝。`repair` 仅修复与旧版完全一致的规则，保留内网、回环、云元数据地址等限制。返回 `repaired` 表示已修复，原来运行的 SS 会短暂重启。返回 `unchanged` 表示规则已是新版，不重启。若自定义过规则，程序会停止并保留原文件。SSH、端口、密码和防火墙不变，小火箭和 Surge 断开重连即可，无需重新导入。

**导出小火箭链接和二维码**。若 SSH 和 SS 均已部署，运行以下命令。

```bash
fscc server show --wecom-zip
```

只有 SSH 时改用 `fscc server ss deploy --wecom-zip`。按提示输入两次 ZIP 密码和一次企业微信机器人地址，群里收到的 `fscc.zip` 包含五个文件。详见[解压与导入](#加密-zip)。

## 在 Mac 上安装

准备好 Rust 1.89 或更新版本、Cargo 和 Xcode 命令行工具。安装和更新都使用 `./install.sh`，无需 sudo。

```zsh
git clone https://github.com/fusionseek/fscc.git
cd fscc
./install.sh
```

新开一个 zsh 终端，输入 `fscc --version` 应看到 `fscc 0.6.1`。使用 Claude 前请安装 Claude Code，确保 `claude` 在 PATH 中并完成登录。

安装器按 Cargo.lock 编译，将可执行文件复制到 `~/.local/bin/fscc`，再更新 `~/.zshrc` 中的 fscc 入口。设置了 `ZDOTDIR` 时使用该目录的 `.zshrc`。重复安装不会新增重复入口。安装完成后可移动源码目录。

- `./install.sh --prebuilt` 安装当前项目已编译的 `target/release/fscc`，仅用于可信且与当前 Mac 兼容的构建。
- `./install.sh --no-shell` 保持 shell 配置不变。可直接运行 `~/.local/bin/fscc`。
- 如果只需要普通代理，请跳至 [使用普通 SOCKS5 节点](#使用普通-socks5-节点)。

## 部署前先确认

- VPS 需要 AlmaLinux、Debian 或 Ubuntu，使用 systemd 和 Python 3.6 或更高版本。部署 SSH 需要运行中的 OpenSSH Server、`ssh-keygen` 和 Ed25519 支持。请保留管理连接，直到新节点验证通过。
- SS 支持 x86_64 和 aarch64，Python 需支持 lzma。首次安装默认通过 HTTPS 从 GitHub 下载并校验 [shadowsocks-rust v1.25.0](https://github.com/shadowsocks/shadowsocks-rust/releases/tag/v1.25.0)。[离线安装](#离线安装-shadowsocks)可以使用本地归档。
- 示例中的 `203.0.113.10` 是文档地址，请换成客户端能访问的 VPS 数字 IP。`--port` 是 SSH 外部端口，`--ss-port` 是 SS 的 TCP 和 UDP 端口，范围为 1024 到 65535。两者须不同。有 NAT 时请为 SS 配置同端口映射。
- 如果 firewalld 正在运行，脚本默认在其默认区域放行 SS 端口的 TCP 和 UDP 入站，补齐运行时规则和永久规则。使用 `--no-firewall` 可跳过添加，不会撤销已有规则。其他主机防火墙、非默认区域和云安全组需要自行配置，建议仅向可信来源放行。SSH 保留原有端口和防火墙设置。

AlmaLinux 缺少工具时可在 VPS 以 root 身份安装。

```bash
dnf install -y python3 openssh-clients shadow-utils policycoreutils curl libarchive
systemctl is-active sshd.service
```

## 从 Mac 远程部署

```zsh
fscc server deploy
fscc doctor vps
fscc run vps
```

按提示输入 VPS 的 IP、管理账号和 SSH 端口。第一次使用会调用 `ssh-keygen` 生成专用密钥，建议设置私钥口令。首次连接请通过 VPS 控制台核对主机指纹。

Mac 通过系统 OpenSSH 发送内置部署脚本和专用公钥，VPS 无需预装 `fscc`。成功后标准输出只有一行 `fscc+ssh://` 地址，Mac 自动将它保存为 `vps`。同名节点的地址或主机公钥不同时保留旧节点。要导出 SS 密码，另行运行 `fscc server ss show`。

也可以使用指定管理密钥和非默认端口。下面先预检，再部署为 `work`。

```zsh
fscc server deploy --host 203.0.113.10 --port 2222 --user admin -i ~/.ssh/id_ed25519 --ss-port 8388 --check
fscc server deploy --host 203.0.113.10 --port 2222 --user admin -i ~/.ssh/id_ed25519 --ss-port 8388 --name work
fscc doctor work
fscc server ss show --host 203.0.113.10 --port 2222 --user admin -i ~/.ssh/id_ed25519
```

Mac 上 `server deploy` 和所有 `server ss` 命令共用以下 SSH 管理参数。

| 选项 | 用途 |
| --- | --- |
| `--host` | VPS 数字 IP，省略时交互输入。脚本调用时必须提供 |
| `--port`、`-p` | 管理 SSH 端口，默认 22 |
| `--user` | 默认 root。其他管理员需要免交互 `sudo -n` |
| `--identity`、`-i` | 管理私钥路径。也可使用 OpenSSH 默认密钥或本机 agent |

管理连接不加载 SSH 配置文件，不转发 agent。管理私钥和转发专用私钥 `~/.ssh/fscc_vps` 均保留在 Mac。若 sudo 需要密码，可在 VPS 上使用下面的部署方式。

## 在 Linux VPS 上直接部署

在 VPS 上以 root 身份执行。普通用户可使用 `sudo`。确认 `/usr/local/bin/fscc` 没有同名的其他工具，安装或升级都可用这段命令。

```bash
(
  set -eu
  tmp=$(mktemp -d)
  cd "$tmp"
  base=https://github.com/fusionseek/fscc/releases/download/v0.6.1
  curl -fsSL --proto '=https' --proto-redir '=https' "$base/fscc" -o fscc
  curl -fsSL --proto '=https' --proto-redir '=https' "$base/SHA256SUMS" -o SHA256SUMS
  sha256sum -c SHA256SUMS
  install -m 0755 fscc /usr/local/bin/fscc
  unlink fscc
  unlink SHA256SUMS
  cd /
  rmdir "$tmp"
)
```

Linux 版用 Python 标准库运行，默认显示英文提示。支持中文的终端可在操作后加 `--lang zh`。如果只部署 SS，直接跳到[单独部署和管理 Shadowsocks](#单独部署和管理-shadowsocks)。

**第一步，在 Mac 上运行 `fscc keygen`。** 复制它输出的整行 `ssh-ed25519` 公钥，私钥留在 Mac。已有密钥时该命令只显示公钥。

**第二步，在 VPS 上运行 `fscc server deploy`。** 按提示确认外部 IP 和 SSH 端口，粘贴公钥。也可以使用已上传的公钥文件，`--key-file -` 支持从标准输入读取。

```bash
fscc server deploy --host 203.0.113.10 --port 22 --key-file ./fscc_vps.pub --check
fscc server deploy --host 203.0.113.10 --port 22 --key-file ./fscc_vps.pub
```

**第三步，在 Mac 导入。** 通过可信管理连接复制 VPS 输出的整行 `fscc+ssh://fsccproxy@…?hostkey=…`，运行以下命令。

```zsh
fscc add vps     # 在隐藏提示下粘贴地址
fscc doctor vps
fscc run vps
```

忘记复制地址时，在 VPS 上运行 `fscc server show`，必要时加 `--host 203.0.113.10 --port 22`。它读取现有授权和主机公钥，不重新部署、不重载服务。旧版直接运行 `python3 -I deploy-server.py --host … --key-file …` 仍只部署 SSH。使用新命令 `python3 -I deploy-server.py server deploy` 才默认部署两项服务。

### 预检与部分成功

- `--check` 预检所选服务，不创建远程账号、不修改正式服务配置或防火墙、不保存节点、不输出节点 URI 和密码。Mac 首次预检 SSH 时可能提示生成专用密钥。SS 会检查架构、已有安装和端口，默认不下载二进制。预检不验证云安全组和外部可达性。
- `--ssh-only` 只部署或预检 SSH，不能与 `--ss-port`、`--ss-archive`、`--no-firewall`、`--wecom-surge` 或 `--wecom-zip` 一起使用。它不会卸载已部署的 SS。
- 联合部署先处理 SSH，再处理 SS。**退出码 4** 表示 SSH 已就绪但 SS 失败。ZIP 模式不发送文件，也不输出地址。其他模式仍输出 SSH 地址，Mac 会校验并保存有效节点。检查错误后用 `fscc server ss deploy` 单独重试，无需重新授权 SSH。

## 单独部署和管理 Shadowsocks

已有 SSH 节点时，可直接补装 SS。此操作不需要 `fscc keygen`，不会读写 Mac 节点配置或改动 SSH 授权。下面的命令在 Mac 和 VPS 上任选一处执行。Mac 上可追加 SSH 管理参数，Linux 本机请使用 root 身份。

```bash
fscc server ss deploy --host 203.0.113.10 --check
fscc server ss deploy --host 203.0.113.10
```

**`server ss deploy` 和 `server ss show` 默认输出包含密码的一行 Surge 配置。** 请在私密终端中操作，避免将输出写进共享日志。把完整一行放进 Surge 配置已有的 `[Proxy]` 段，按需要在策略组或规则中引用 `FSCC-SS`。以下仅展示格式，请粘贴命令输出的真实配置。

```ini
[Proxy]
FSCC-SS = ss, 203.0.113.10, 8388, encrypt-method=2022-blake3-aes-256-gcm, password=<服务端生成的完整密码>, udp-relay=true
```

[Surge 手册](https://manual.nssurge.com/policies/shadowsocks.html)说明此方法使用 32 字节密钥的 Base64 编码。保留结尾的 `=`。需要其他兼容客户端时，可用 `--uri` 导出 [SIP002](https://shadowsocks.org/doc/sip002.html) 格式的 `ss://` 地址。它也含完整密码。`fscc add` 接受 SSH 和 SOCKS5 节点，SS 配置请交给 Surge 或支持该方法的客户端。

下表命令可在两端使用。Mac 上请追加 SSH 管理参数，或根据提示输入。Linux 本机的 `show` 默认读取部署时的 IP，`--host` 仅覆盖本次导出地址。

| 命令 | 结果 |
| --- | --- |
| `fscc server ss deploy --ss-port 8388` | 安装或验证服务。重复部署同一地址时沿用端口和密码，自动迁移已知旧版出站规则 |
| `fscc server ss show --surge` | 查看当前 Surge 配置，不改密码 |
| `fscc server ss show --uri` | 查看 `ss://` 地址 |
| `fscc server ss repair` | 修复旧版 IPv4 出站规则。重复执行不会重启服务，不显示密码 |
| `fscc server ss status` | 输出 `active`、`inactive` 或 `not installed`。检查 systemd 与服务账号的 TCP、UDP 监听，不输出密码 |
| `fscc server ss rotate --yes` | 更换密码并重启服务。成功后输出 `rotated`，重新执行 `show` 更新所有客户端 |
| `fscc server ss uninstall --yes` | 停止并移除托管的 SS 服务和配置，成功后输出 `uninstalled` |

首次部署未指定 `--ss-port` 时使用 8388。已有安装时省略该参数会沿用当前端口。要更换实际监听端口或部署 IP，先检查安全组，确认可接受服务中断和密钥更换，再卸载并重装。`status` 只检查 VPS 本机状态，部署后还应在 Surge 中测试。检查服务日志可在 VPS 执行 `journalctl -u fscc-ss.service -n 50`。

### 离线安装 Shadowsocks

如果 VPS 无法从 GitHub 下载，在可联网的设备下载与 VPS 架构匹配的 [v1.25.0 原始归档](https://github.com/shadowsocks/shadowsocks-rust/releases/tag/v1.25.0)，将压缩包传到 VPS。Linux 本机的 `server deploy` 或 `server ss deploy` 支持 `--ss-archive FILE`。例如在 x86_64 上运行以下命令。

```bash
pkg=/root/shadowsocks-v1.25.0.x86_64-unknown-linux-musl.tar.xz
fscc server ss deploy --host 203.0.113.10 --ss-archive "$pkg" --check
fscc server ss deploy --host 203.0.113.10 --ss-archive "$pkg"
```

aarch64 使用 `shadowsocks-v1.25.0.aarch64-unknown-linux-musl.tar.xz`。在线和离线安装都会在解压前检查归档大小及内置的 SHA-256，拒绝超过 16 MiB 或校验不符的文件。指定本地包时 `--check` 也会校验归档。

## 从 VPS 发送到企业微信

### 加密 ZIP

Linux 版从 0.5.0 起支持 `--wecom-zip`，0.6.0 在保留原有三个文件的基础上新增两个小火箭文件。请在 VPS 的可信交互终端执行，选择符合当前部署情况的一条命令。Mac 端无需额外操作，发送时默认不会打印 SSH 地址或 SS 密码。

| VPS 现状 | 以 root 身份执行 |
| --- | --- |
| SSH、SS 都已部署，只需导出 | `fscc server show --wecom-zip` |
| 已有 SSH，补装 SS 后导出 | `fscc server ss deploy --wecom-zip` |
| 全新部署两项服务并导出 | `fscc server deploy --wecom-zip` |

`fscc server ss show --wecom-zip` 也能导出同一个文件。只导出时会检查已有 SSH 授权和 SS 配置，不会更改服务或轮换密钥。缺少必要配置时停止，不会发送不完整的压缩包。需要指定地址时使用 `--host` 指定公网 IP，`--port` 指定 SSH 外部端口，部署时可用 `--ss-port` 指定 SS 端口。

1. 按提示确认 VPS 对外地址和 SSH 端口。发送前输入两次 ZIP 密码，再输入企业微信群机器人的 Webhook 地址或 `key=` 后的值。密码与机器人地址均隐藏输入，不支持命令行传入或管道输入。
2. 程序在内存中使用系统 [libarchive](https://man.archlinux.org/man/archive_write_set_options.3.en) 创建 AES-256 ZIP，验证每个条目的加密标志，再通过同一个机器人上传并发送文件。AlmaLinux 如缺少依赖，可运行 `dnf install -y libarchive`。加密失败时停止，不回退到明文。
3. 群里收到 `fscc.zip` 后，使用支持 WinZip AES-256 的工具解压。**密码应足够长且独立，通过另一条可信渠道告知收件人。** 文件名可见。ZIP 中不包含机器人地址、解压密码、SSH 私钥或服务端管理文件。

| 文件 | 使用方法 |
| --- | --- |
| `fscc.txt` | 一行 `fscc+ssh://` 地址。在已持有对应私钥的 Mac 上执行 `fscc add vps --stdin < fscc.txt`，再运行 `fscc doctor vps` |
| `shadowsocks.json` | 供 `sslocal -c shadowsocks.json` 使用，客户端 SOCKS 默认监听 `127.0.0.1:1080` |
| `surge.conf` | 独立配置，启用后默认流量通过 `FSCC-SS`。如需保留现有分流策略，只复制 `[Proxy]` 下的节点行 |
| `shadowrocket.txt` | 小火箭可粘贴导入的单行链接 |
| `shadowrocket.png` | 小火箭可扫描的二维码 |

#### 在 iPhone 上导入小火箭

解压后任选一种方式。两份文件指向同一条 `ss://` 链接，导入一次即可。确认节点地址和端口后，在小火箭中选择 `FSCC-SS` 并测试连接。

- 如果在 **iPhone** 上解压，打开 `shadowrocket.txt`，复制整行链接，回到小火箭确认导入。若未弹出提示，可使用首页的粘贴功能。
- 如果在**另一台可信设备**上解压，打开 `shadowrocket.png`，用小火箭的扫码功能扫描屏幕上的二维码。

二维码在 VPS 内存中生成，不增加运行依赖，也不调用外部生成服务。为适配[小火箭对百分号转义的解析差异](https://github.com/MHSanaei/3x-ui/issues/7146)，这两份文件使用 Base64URL 编码的用户信息。`fscc server ss show --uri` 仍按 [SIP002](https://shadowsocks.org/doc/sip002.html) 输出标准链接。

**小火箭链接和二维码、SS 与 Surge 配置都含完整 SS 密码。** 只向可信私密群发包，勿上传到在线解码网站或公开分享截图。若密码泄露，请执行 `fscc server ss rotate --yes` 并重新导出，更新各客户端。

### 旧版文本消息

以下选项仍会发送明文。每次只选择一种格式，不添加发送选项时不会联系企业微信。

| VPS 命令 | 发送内容 |
| --- | --- |
| `fscc server show --wecom` | 只发送 SSH 服务器公钥的 `hostkey` 值，不能单独导入 |
| `fscc server show --wecom-uri` | 完整 SSH 地址，包含 VPS IP、端口、转发账号和主机公钥，可导入 Mac |
| `fscc server ss show --wecom-surge` | **Surge 节点行，包含可直接使用的 SS 密码** |

`server ss show` 和 `server ss deploy` 的 `--wecom` 是 `--wecom-surge` 的别名。联合部署时可选 `fscc server deploy --wecom`、`--wecom-uri` 或 `--wecom-surge`。使用这些文本选项时联合部署的标准输出仍只有 SSH 地址。

### 发送失败

`--check` 不能发送通知。脚本不会保存 Webhook 或 ZIP 密码，通过 HTTPS 直连 `qyapi.weixin.qq.com:443`，不跟随重定向。**退出码 3** 表示未能确认发送成功。若已提示文件上传成功，群消息仍可能发送失败。先检查群聊，需要时用 `fscc server show --wecom-zip` 重发。程序不会自动重发、改发明文或回滚部署。

## VPS 账号、权限和恢复

### Shadowsocks

- 专用系统账号 `fsccss` 使用 nologin，服务为 `fscc-ss.service`，程序位于 `/usr/local/bin/fscc-ssserver`。`/etc/fscc-ss/` 权限 `0750`，`server.json` 与 `outbound.acl` 权限 `0640`，属主和组为 `root:fsccss`。`managed.json` 权限 `0600`。配置中保存可直接使用的密码。
- SS 提供通用代理能力，服务按部署 IP 的地址族监听所有本地地址。出站 ACL 限制回环、常见内网、元数据地址和配置的 VPS IP。SSH 的 Claude 域名白名单只用于 SSH 节点。程序拒绝接管非托管同名服务或已被修改的托管文件。
- 卸载只撤销部署时记录的新增 firewalld 规则，保留已有规则、`fsccss` 系统账号和 SSH 节点。若防火墙规则无法清理，先恢复 firewalld 再重试。云安全组需另行清理。

### SSH

以后可以直接输入 `fscc`，选择已保存的节点。SSH 隧道随本次会话启停，使用专属的本地 Unix 套接字。连接时由本机 OpenSSH 询问私钥口令。服务器主机密钥变更时会拒绝连接，请通过独立可信渠道核实新密钥，再通过 VPS 上的 `fscc server show` 获取新地址，用 `fscc add vps --replace` 更新节点。

启用 SELinux 时，脚本在替换或回滚文件后使用 `restorecon` 按本机策略恢复文件标签。系统有 `matchpathcon` 时还会校验标签。脚本不会关闭 SELinux。若启用 FIPS 或 SSH 策略不接受 Ed25519，部署会停止。AlmaLinux 8 的服务还可能在启动时通过 `CRYPTO_POLICY` 覆盖设置，须以实际连接结果为准。参考 [OpenSSH 和 FIPS 限制](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/htmlsingle/securing_networks/index)、[EL8 和 EL9 的策略差异](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/considerations_in_adopting_rhel_9/assembly_security_considerations-in-adopting-rhel-9) 和 [SELinux 文件标签](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/troubleshooting-problems-related-to-selinux_using-selinux)。

#### SSH 部署范围与恢复

- 脚本新增受限系统账号 `fsccproxy`，仅允许专用公钥。它保留原有 SSH 端口，在 `/etc/ssh/sshd_config` 末尾管理一个 `Match User fsccproxy` 区块。授权文件为 `/etc/ssh/fsccproxy.keys`。SSH 隧道不开放公网 SOCKS 端口。
- 仅允许通过 SSH 转发到 `api.anthropic.com`、`claude.ai`、`claude.com`、`platform.claude.com` 的 443 端口。该账号不支持 Shell、SFTP、反向转发。WebFetch、GitHub、第三方 MCP 等其他目标默认受限。参见 [OpenSSH 转发设置](https://man.openbsd.org/sshd_config#PermitOpen) 和 [Claude Code 网络要求](https://code.claude.com/docs/en/network-config)。
- 若 VPS 已有同名非托管账号，脚本会拒绝接管。默认只允许一台 Mac 的专用公钥。更换前先确认新公钥，部署时加 `--replace-key` 会替换旧授权，已有 SSH 连接不会立刻中断。
- 脚本用 `sshd -t` 和 `sshd -T` 验证候选配置，修改配置前备份到 `/etc/ssh/sshd_config.fscc-backup-*`，在需要时重载 AlmaLinux 的 `sshd.service` 或 Ubuntu / Debian 的 `ssh.service`。若重载失败，尝试恢复原配置和授权。已创建的受限用户会保留，方便重试。
- 如果有自定义 `Match Address`、`AllowUsers`、`AllowGroups` 或非标准 SSH 启动参数，请核对客户端实际来源地址下的有效配置。脚本不自动放宽管理策略。被 NAT 映射的 VPS 需要显式传入 Mac 实际访问的 IP 和外部端口。
- 要停用新连接，可将 `/etc/ssh/fsccproxy.keys` 移出原位置。移除管理区块前先备份，删除该区块后先执行 `sudo /usr/sbin/sshd -t`，确认无误后在 AlmaLinux 执行 `sudo systemctl reload sshd.service`，在 Ubuntu / Debian 执行 `sudo systemctl reload ssh.service`。不要用旧的整份备份覆盖其他人后来添加的设置。

## 使用普通 SOCKS5 节点

输入 `fscc`，用 ↑ ↓ 选中「添加并使用新节点」或「临时节点」，按 Enter。按 q 退出。添加后会直接尝试启动 Claude。

如果希望先测试再启动，可以分步执行。

```zsh
fscc add work
fscc doctor work
fscc run work
```

`fscc add` 在隐藏输入提示下读取地址。下面是格式示例，其中的 IP 是文档示例地址，需要换成实际 SOCKS5 节点。不要把密码作为命令行参数传入。

```text
192.0.2.10:1080
socks5://192.0.2.10:1080
socks5h://alice:p%40ss@192.0.2.10:1080
socks5h://alice:password@[2001:db8::10]:1080
```

- 节点地址只接受数字 IPv4 或带方括号的 IPv6，避免先使用本地 DNS 查找代理。两种协议前缀都让 SOCKS5 节点解析目标域名。用户名和密码应按 URL 百分号编码，例如 `@` 写成 `%40`，`%` 写成 `%25`。
- 保存的配置位于 `~/.config/claude-cc/proxies.json`，文件权限为 `0600`。**密码以明文保存**。如果不想写入磁盘，请选「临时节点」。可通过 `CLAUDE_CC_CONFIG` 指定另一个绝对文件路径。
- [SOCKS5 用户名密码认证](https://www.rfc-editor.org/rfc/rfc1929#section-3) 本身没有加密保护。请优先选受信任且有加密保护的链路，避免在不可信网络上裸传代理密码。Claude API 的 HTTPS 会话由 Claude 自己完成，`fscc` 不替换证书。

## 命令

| 操作 | 命令 |
| --- | --- |
| 查看版本 | `fscc --version` |
| 部署或预检 VPS 节点 | `fscc server deploy` / `fscc server deploy --check` |
| 生成或查看 Mac 专用公钥 | `fscc keygen` |
| 选择节点，或使用一次性地址 | `fscc` |
| 添加 / 更新节点 | `fscc add work` / `fscc add work --replace` |
| 列出节点名称，不显示地址和凭据 | `fscc list` |
| 删除节点 | `fscc remove work` |
| 测试代理与 TLS | `fscc doctor work` |
| 启动指定节点 | `fscc run work` |
| 指定网卡 | `fscc run work --interface en0` |
| 为 Claude 传参数 | `fscc run work -- --continue` |
| 选节点后恢复会话 | `fscc -- --resume` |
| 在交互式 zsh 里继续 / 恢复 | `fscc --continue` / `fscc --resume` |
| 从密码管理器读取 | 将只输出一行完整 URI 的命令通过管道接到 `fscc add work --stdin` |

`fscc doctor` 会先让 SOCKS5 尝试连接 `api.anthropic.com:443`，然后在相同沙箱里使用系统 curl 对 API 首页发送无登录凭据的 HTTPS HEAD 请求。HTTP 401 或 404 也可以说明 TLS 链路已建立。它不能验证账户权限、模型访问权限或出口位置。

## 网络限制与边界

1. SSH 节点使用系统 OpenSSH，通过 `-B enN` 选择源接口地址，并固定核验主机公钥。普通 SOCKS5 节点使用独立 TCP 连接和 macOS 的接口绑定选项。远程节点默认绑定唯一可用且地址族匹配的 `enN` 网卡。如果有多个候选项，请使用 `--interface en0` 等参数。绑定失败或网卡变化时不回退到默认路由。本机回环节点交由该节点自身处理后续出口。
2. [Claude Code 支持 HTTP(S) 代理](https://code.claude.com/docs/en/network-config)。每个会话独占一个随机回环端口及随机凭据，把 HTTP CONNECT 转发给 SOCKS5。直接 HTTP、UDP、SOCKS4、无认证接入本地转发端口和认证降级均会失败。
3. 启动前先做 SOCKS5 握手、认证与目标连接预检。预检失败就不会启动 Claude。运行中节点不可用时，新请求返回错误或超时，不切换节点、不尝试直连。Claude 可能重试同一节点，网络恢复后可继续使用。SSH 进程退出时，fscc 会结束受限会话。已有连接的断开时间取决于 TCP 超时。
4. 新会话通过环境变量与私有临时 `--settings` 文件覆盖大小写 HTTP(S) 代理及 `NO_PROXY`。Claude 使用现有登录与项目设置。启动器关闭非必要通信和共享后台代理。正常退出时删除临时设置。已有的 Claude、IDE、浏览器和系统服务不受控制。
5. macOS `sandbox-exec` 限制 Claude 及其子进程，只允许连到本次回环 TCP 端口。沙箱还限制读取节点文件、专用私钥、路由表、常用 Wi-Fi 配置和部分系统网络服务。它无法让全部 macOS API 统一报告「离线」，也不构成虚拟机级别的隔离。依赖本地监听、SSH、调试端口、OAuth 浏览器回调或额外 IPC 的工具可能不可用。建议事先完成 Claude 登录。
6. 不读取系统代理、不调用 Surge 管理命令。物理网卡绑定有助于独立路由，但不能保证绕过系统级 Network Extension、透明接管或代理服务端的分流。若有严格出口要求，需要结合目标节点的访问记录核对。这个程序不会自动更改 Surge 或系统路由。

## 构建、测试和终端入口

```zsh
# 在仓库根目录运行
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash tests/install.sh
python3 -B tests/deploy_server.py
python3 -B tests/ss_binary.py
python3 -B tests/ss_service.py
python3 -B tests/ss_cli.py
python3 -B tests/zip_memory.py
python3 -B tests/zip_cli.py
python3 -B tests/qr_check.py  # 可选，需 macOS、Swift 和 Vision
python3 -B tests/wecom_zip.py
python3 -B tests/wecom.py  # 模拟企业微信接口，不发送真实消息
python3 -B tests/ssh_e2e.py  # 可选，需要 Homebrew libssh
./target/release/fscc --help
```

`bash tests/install.sh` 在临时目录里检查安装和更新，不读取真实代理配置。

`qr_check.py` 使用 macOS Vision 离线识别测试 ZIP 解压后的二维码，逐字节核对其内容和文本链接。此检查不覆盖 iPhone 实机导入或联网。

本地服务端单元测试使用临时目录和模拟服务。GitHub Actions 在断网的 AlmaLinux 8、9、10 临时容器中测试 SSH 和 SS，使用本地 sshd 和预先校验的 Shadowsocks 程序验证 TCP、UDP 转发和访问限制。还会从实际部署中生成、解密测试 ZIP，并用其中的 JSON 启动 sslocal。容器不运行完整 systemd，无法验证宿主机 SELinux 强制策略。两个容器测试只可在隔离环境中运行。

在 Apple Silicon macOS 26 上验证。测试使用真实 Seatbelt 沙箱、本机模拟 SOCKS5 和 Python 3 替身，无需外网或 Claude 账号。运行时需要本机的 `/usr/bin/sandbox-exec` 和 PATH 中的 `claude`。若沙箱不可用，启动器不会降级为直接执行。

开发时可使用 `source ./fscc.zsh`，仅让当前交互式 zsh 运行工作目录的发布版。安装脚本写入的入口使用 `~/.local/bin/fscc`，保留系统 `cc` 编译器。卸载时删除 `~/.local/bin/fscc` 并移除 zsh 配置中由 `# >>> fscc` 至 `# <<< fscc` 标记的区块，重开终端即可。已保存的代理配置可继续保留。
