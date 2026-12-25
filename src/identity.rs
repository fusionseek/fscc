//! Dedicated client key. Only its public half may be printed or transferred.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    env, fs,
    io::{self, IsTerminal},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    process::Command,
};

pub fn private_path() -> Result<PathBuf> {
    let home = PathBuf::from(env::var_os("HOME").context("未设置 HOME")?);
    ensure!(home.is_absolute(), "HOME 必须为绝对路径");
    Ok(home.join(".ssh/fscc_vps"))
}

pub fn checked_key() -> Result<PathBuf> {
    let key = private_path()?;
    let meta = key
        .symlink_metadata()
        .context("没有专用私钥，请在 Mac 先运行 fscc keygen")?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "~/.ssh/fscc_vps 必须是本人所有的普通私钥文件，且仅限本人读写"
    );
    Ok(key)
}

fn public_line(text: &str) -> Result<String> {
    let mut fields = text.split_whitespace();
    let kind = fields.next().unwrap_or_default();
    let data = fields.next().unwrap_or_default();
    let blob = STANDARD.decode(data).context("Ed25519 公钥格式不正确")?;
    ensure!(
        kind == "ssh-ed25519"
            && blob.len() == 51
            && blob.starts_with(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"),
        "~/.ssh/fscc_vps.pub 需要是 Ed25519 公钥"
    );
    Ok(format!("ssh-ed25519 {data} fscc-vps"))
}

pub fn print_or_create() -> Result<()> {
    let line = public_or_create()?;
    eprintln!("将下方整行公钥交给 VPS 部署脚本，私钥仅保留在这台 Mac 上。");
    println!("{line}");
    Ok(())
}

pub fn public_or_create() -> Result<String> {
    let private = private_path()?;
    let public = private.with_extension("pub");
    if !private.try_exists()? {
        ensure!(
            private.symlink_metadata().is_err() && public.symlink_metadata().is_err(),
            "密钥路径已存在冲突文件，未覆盖，请核对 ~/.ssh/fscc_vps 和对应 .pub"
        );
        ensure!(
            io::stdin().is_terminal(),
            "首次生成密钥请在交互式终端运行 fscc keygen"
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(private.parent().unwrap())?;
        eprintln!("首次生成专用 Ed25519 密钥，请为本机私钥设置口令。");
        let status = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-a", "100", "-C", "fscc-vps", "-f"])
            .arg(&private)
            .status()
            .context("无法启动 ssh-keygen")?;
        ensure!(status.success(), "生成密钥已取消或失败");
    }
    checked_key()?;
    let meta = public
        .symlink_metadata()
        .context("缺少 ~/.ssh/fscc_vps.pub，未覆盖既有私钥")?;
    ensure!(
        meta.is_file()
            && meta.len() < 4096
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o022 == 0,
        "专用公钥的类型或权限异常"
    );
    public_line(&fs::read_to_string(public)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_print_private_material_or_injected_options() {
        assert!(public_line("-----BEGIN OPENSSH PRIVATE KEY-----").is_err());
        assert!(public_line("command=foo ssh-ed25519 AAAA").is_err());
        assert!(public_line("ssh-ed25519 AAAA").is_err());
        let data =
            STANDARD.encode([b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), &[1; 32]].concat());
        assert_eq!(
            public_line(&format!("ssh-ed25519 {data} user@host\nother-material")).unwrap(),
            format!("ssh-ed25519 {data} fscc-vps")
        );
    }
}
