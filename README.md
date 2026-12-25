# fscc

`fscc` 在 macOS 上通过指定的 SSH 或 SOCKS5 节点运行 Claude Code。节点不可用时会拒绝直连。它只为本次前台会话和子进程设置限制，保留原有的 Claude 登录信息、系统代理和 Surge 配置。

[下载 Linux 服务端单文件](https://github.com/fusionseek/fscc/releases/download/v0.3.2/fscc) · [核对 SHA-256](https://github.com/fusionseek/fscc/releases/download/v0.3.2/SHA256SUMS) · [查看服务端源码](deploy-server.py)

## 在 Mac 上安装

准备好 Rust 1.89 或更新版本、Cargo 和 Xcode 命令行工具。安装和更新都使用 `./install.sh`，无需 sudo。

```zsh
git clone https://github.com/fusionseek/fscc.git
cd fscc
./install.sh
```

新开一个 zsh 终端，输入 `fscc --version` 应看到 `fscc 0.3.2`。使用 Claude 前请安装 Claude Code，确保 `claude` 在 PATH 中并完成登录。

安装器按 Cargo.lock 编译，将可执行文件复制到 `~/.local/bin/fscc`，再更新 `~/.zshrc` 中的 fscc 入口。设置了 `ZDOTDIR` 时使用该目录的 `.zshrc`。重复安装不会新增重复入口。安装完成后可移动源码目录。

- `./install.sh --prebuilt` 安装当前项目已编译的 `target/release/fscc`，仅用于可信且与当前 Mac 兼容的构建。
- `./install.sh --no-shell` 保持 shell 配置不变。可直接运行 `~/.local/bin/fscc`。
- 如果只需要普通代理，请跳至 [使用普通 SOCKS5 节点](#使用普通-socks5-节点)。

## 在自己的 VPS 上部署 SSH 节点

有两种部署方式，任选一种。VPS 需要运行 systemd、OpenSSH 和 Python 3.6 或更高版本，支持 AlmaLinux、Ubuntu 和 Debian。请保留当前 SSH 管理连接，直到新节点验证通过。在 AlmaLinux 上缺少依赖时，可在 VPS 以 root 身份安装。

```bash
dnf install -y python3 openssh-clients policycoreutils curl
systemctl is-active sshd.service
```

### 方式一 · 在 Mac 上直接部署

```zsh
fscc server deploy
fscc doctor vps
fscc run vps
```

按提示输入 VPS 的数字 IP、SSH 管理账号和外部端口。首次使用时，程序会调用 ssh-keygen 生成专用密钥，请设置私钥口令。首次 SSH 连接时请通过 VPS 控制台核对主机指纹。

Mac 使用系统 OpenSSH 和现有管理账号，将内置的 [部署脚本](deploy-server.py) 与专用公钥通过 SSH 标准输入发送给 VPS。无需在 VPS 上另行下载工具。部署成功会输出一行 `fscc+ssh://` 地址并保存为 `vps`。如果同名节点的地址或主机公钥不同，程序会保留旧节点。

也可以显式指定参数。请将示例 IP、端口、管理账号和管理密钥路径换成实际值。

```zsh
fscc server deploy --host 203.0.113.10 --port 2222 --user admin -i ~/.ssh/id_ed25519 --check
fscc server deploy --host 203.0.113.10 --port 2222 --user admin -i ~/.ssh/id_ed25519 --name work
fscc doctor work
```

- 提供 `--host` 时默认使用 root 和端口 22。非 root 账号需要已具备非交互 sudo 权限。如果 sudo 需要密码，直接使用方式二即可。
- 管理连接不加载 SSH 配置文件。可使用 `-i` 指定管理私钥，或使用本机 OpenSSH 默认密钥、agent。程序不会转发 agent，管理私钥与 `~/.ssh/fscc_vps` 均保留在 Mac。
- `--check` 只预检服务端配置和公钥，不创建远端账号、不替换 SSH 配置、不重载服务、不保存节点。Mac 若缺少专用密钥，首次预检也会提示生成。

### 方式二 · 在 VPS 上下载单文件部署

**先在 Mac 上**运行以下命令，复制输出的整行 `ssh-ed25519` 公钥。请勿上传私钥。再次运行只会显示已有公钥。

```zsh
fscc keygen
```

**在 VPS 上**以 root 身份下载并校验版本固定的服务端文件。它使用系统 Python 3 标准库，x86_64 和 ARM64 共用同一个脚本，无需在服务器上编译 Rust。安装目标为 `/usr/local/bin/fscc`，请确认此处没有其他同名工具。

```bash
(
  set -eu
  tmp=$(mktemp -d)
  cd "$tmp"
  base=https://github.com/fusionseek/fscc/releases/download/v0.3.2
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

```bash
fscc server deploy
```

Linux 版默认显示纯英文提示，适合无法显示汉字的 VPS 网页控制台。支持中文的终端可用 `fscc server deploy --lang zh`。语言只影响提示和帮助，地址始终是同一行 ASCII 文本。

| 屏幕提示 | 输入内容 |
| --- | --- |
| `VPS public IP address` | Mac 连接 VPS 时使用的数字 IP |
| `External SSH port` | SSH 对外端口，通常为 22 |
| `Paste the full ssh-ed25519 public key` | Mac 上 `fscc keygen` 输出的整行公钥 |

方括号中有默认值时，可按回车接受。服务器有 NAT 映射时需要填写外部 IP 和端口。若 root 的 PATH 不包含 `/usr/local/bin`，可使用 `/usr/local/bin/fscc server deploy`。以普通账号登录时可使用 `sudo /usr/local/bin/fscc server deploy`。

也可以在 VPS 用已经上传的公钥预检，确认无误后部署。

```bash
fscc server deploy --host 203.0.113.10 --port 22 --key-file ./fscc_vps.pub --check
fscc server deploy --host 203.0.113.10 --port 22 --key-file ./fscc_vps.pub
```

将部署成功后输出的整行 `fscc+ssh://fsccproxy@…?hostkey=…` 地址复制回 Mac。地址中包含服务器公钥，请通过可信管理连接获取。旧用法 `python3 -I deploy-server.py --host … --key-file …` 仍可用。

```zsh
fscc add vps     # 提示时粘贴地址，输入不会回显
fscc doctor vps
fscc run vps
```

### 重新显示节点地址

已在 VPS 上完成部署但没有复制地址时，在 VPS 上以 root 身份运行以下命令。当前版本也能读取 0.3.0 和 0.3.1 部署的节点。

```bash
fscc server show
```

它读取现有授权、SSH 配置和当前主机公钥，请确认 Mac 实际访问的公网 IP 和端口。也可以指定 `fscc server show --host 203.0.113.10 --port 22`。该命令无需再次粘贴 Mac 公钥，不写入配置或重载服务。若尚未部署，请先执行 `fscc server deploy`。`--check` 只做预检，不会输出节点地址。

### 从 VPS 发到企业微信

如果网页控制台无法复制输出，可在 Linux VPS 上运行以下命令。已部署的节点无需重新部署。默认不发送消息。

```bash
fscc server show --wecom       # 只发 hostkey 值
fscc server show --wecom-uri   # 发整行地址，可直接复制到 Mac 的 fscc add vps
```

如果是首次部署，使用 `fscc server deploy --wecom` 或 `fscc server deploy --wecom-uri`。先完成节点配置，看到 `WeCom robot URL or key (hidden) >` 再输入指定群机器人的 Webhook 地址或 `key=` 后的值，按回车。请在可信的交互终端操作，输入不会回显。fscc 不保存机器人密钥。不要将其写进命令行或聊天记录。

- `--wecom` 只发送 `?hostkey=` 后的服务器公钥编码。它能识别主机，不能单独作为节点地址导入。
- `--wecom-uri` 发送一整行 `fscc+ssh://` 地址，群内所有成员都能看到 VPS 的 IP、端口、转发账号及主机公钥。仅在可信群使用，导入前确认消息来源。两种方式都不发送私钥、口令或 Mac 的授权公钥。
- 服务端按[企业微信群机器人文本消息格式](https://developer.cloud.tencent.com/article/1452633)通过 HTTPS 直接访问 `qyapi.weixin.qq.com`，不使用代理环境变量或跟随重定向。VPS 需要可访问该域名的 443 端口。此通知不改变受限 SSH 账号的转发规则。
- 只在 Linux 上明确指定一个发送选项时推送一次。`--check` 不能和通知选项组合。退出码 3 表示节点已就绪，但消息未确认送达。先检查群聊，需要时用 `fscc server show` 加原发送选项重试。脚本不会自动重发或回滚部署。

### 验证与安全限制

以后可以直接输入 `fscc`，选择已保存的节点。SSH 隧道随本次会话启停，使用专属的本地 Unix 套接字。连接时由本机 OpenSSH 询问私钥口令。服务器主机密钥变更时会拒绝连接，请通过独立可信渠道核实新密钥，再重新部署并用 `fscc add vps --replace` 更新节点。

启用 SELinux 时，脚本在替换或回滚文件后使用 `restorecon` 按本机策略恢复文件标签。系统有 `matchpathcon` 时还会校验标签。脚本不会关闭 SELinux。若启用 FIPS 或 SSH 策略不接受 Ed25519，部署会停止。AlmaLinux 8 的服务还可能在启动时通过 `CRYPTO_POLICY` 覆盖设置，须以实际连接结果为准。参考 [OpenSSH 和 FIPS 限制](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/htmlsingle/securing_networks/index)、[EL8 和 EL9 的策略差异](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/considerations_in_adopting_rhel_9/assembly_security_considerations-in-adopting-rhel-9) 和 [SELinux 文件标签](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/troubleshooting-problems-related-to-selinux_using-selinux)。

### 部署范围与恢复

- 脚本新增受限系统账号 `fsccproxy`，仅允许专用公钥。它保留原有 SSH 端口，在 `/etc/ssh/sshd_config` 末尾管理一个 `Match User fsccproxy` 区块。授权文件为 `/etc/ssh/fsccproxy.keys`。不会对外开放 SOCKS 端口，不更改防火墙。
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
5. macOS `sandbox-exec` 限制 Claude 及其子进程，只允许连到本次回环 TCP 端口。沙箱还限制读取节点文件、路由表、常用 Wi-Fi 配置和部分系统网络服务。它无法让全部 macOS API 统一报告「离线」，也不构成虚拟机级别的隔离。依赖本地监听、SSH、调试端口、OAuth 浏览器回调或额外 IPC 的工具可能不可用。建议事先完成 Claude 登录。
6. 不读取系统代理、不调用 Surge 管理命令。物理网卡绑定有助于独立路由，但不能保证绕过系统级 Network Extension、透明接管或代理服务端的分流。若有严格出口要求，需要结合目标节点的访问记录核对。这个程序不会自动更改 Surge 或系统路由。

## 构建、测试和终端入口

```zsh
# 在仓库根目录运行
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash tests/install.sh
python3 -B tests/deploy_server.py
python3 -B tests/wecom.py  # 模拟企业微信接口，不发送真实消息
python3 -B tests/ssh_e2e.py  # 可选，需要 Homebrew libssh
./target/release/fscc --help
```

`bash tests/install.sh` 在临时目录里检查安装和更新，不读取真实代理配置。

本地服务端单元测试使用临时 SSH 配置和真实 OpenSSH 解析器，模拟系统账号、systemd、SELinux 和 FIPS。GitHub Actions 在一次性 AlmaLinux 8、9、10 容器内测试 SSH 认证和转发，使用本地 sshd 模拟服务重载。容器不运行完整 systemd，未验证宿主机 SELinux 强制策略。

在 Apple Silicon macOS 26 上验证。测试使用真实 Seatbelt 沙箱、本机模拟 SOCKS5 和 Python 3 替身，无需外网或 Claude 账号。运行时需要本机的 `/usr/bin/sandbox-exec` 和 PATH 中的 `claude`。若沙箱不可用，启动器不会降级为直接执行。

开发时可使用 `source ./fscc.zsh`，仅让当前交互式 zsh 运行工作目录的发布版。安装脚本写入的入口使用 `~/.local/bin/fscc`，保留系统 `cc` 编译器。卸载时删除 `~/.local/bin/fscc` 并移除 zsh 配置中由 `# >>> fscc` 至 `# <<< fscc` 标记的区块，重开终端即可。已保存的代理配置可继续保留。
