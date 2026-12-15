//! Couche de transport d'exécution distante Zero Trust (`trait ExecTransport` + `SshExecTransport`).
//!
//! Garanties du transport SSH durci :
//! - Clé privée Ed25519 / certificat SSH résolu **exclusivement** via `<private_key_env>_FILE`
//!   (jamais de clé brute dans `exec.yaml` ni dans une variable d'environnement directe).
//! - Copie éphémère en mode `0600` sous `work_dir` (tmpfs `/tmp/trimtab-work` en Docker),
//!   écrasée par des zéros et supprimée systématiquement au `Drop`.
//! - `StrictHostKeyChecking=yes` avec `UserKnownHostsFile` éphémère épinglé depuis
//!   `known_host_fingerprint` (`SHA256:<base64>` vérifié cryptographiquement ou clé publique OpenSSH).
//! - Aucune redirection agent/X11/port, aucun TTY, mode non-interactif (`BatchMode=yes`),
//!   timeout strict avec `kill_on_drop(true)`.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD as B64_STANDARD, STANDARD_NO_PAD as B64_NO_PAD};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::exec::ExecError;
use crate::pack::ExecTargetDef;

static SSH_EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Requête complète passée au transport d'exécution.
#[derive(Debug, Clone)]
pub struct TransportRequest {
    pub target: ExecTargetDef,
    pub command: String,
    pub cwd: Option<String>,
    pub become_root: bool,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

/// Résultat brut retourné par le transport avant redaction/persistance.
#[derive(Debug, Clone)]
pub struct TransportOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
}

/// Interface abstraite de transport d'exécution distante (SSH aujourd'hui, micro-agent mTLS HTTP/gRPC demain).
pub trait ExecTransport: Send + Sync {
    fn execute<'a>(
        &'a self,
        req: &'a TransportRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TransportOutput, ExecError>> + Send + 'a>>;

    fn kind(&self) -> &'static str;
}

/// Transport SSH durci Zero Trust s'appuyant sur `openssh-client` (`ssh` / `ssh-keyscan`).
#[derive(Debug, Clone)]
pub struct SshExecTransport {
    work_dir: PathBuf,
    ssh_binary: String,
    keyscan_binary: String,
}

impl SshExecTransport {
    pub fn new(work_dir: PathBuf) -> Self {
        Self {
            work_dir,
            ssh_binary: "ssh".to_string(),
            keyscan_binary: "ssh-keyscan".to_string(),
        }
    }
}

impl ExecTransport for SshExecTransport {
    fn execute<'a>(
        &'a self,
        req: &'a TransportRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TransportOutput, ExecError>> + Send + 'a>> {
        Box::pin(async move { self.execute_ssh(req).await })
    }

    fn kind(&self) -> &'static str {
        "ssh"
    }
}

impl SshExecTransport {
    async fn execute_ssh(&self, req: &TransportRequest) -> Result<TransportOutput, ExecError> {
        // 1. Charge la clé privée EXCLUSIVEMENT depuis `<private_key_env>_FILE` (Zero Trust).
        let private_key_bytes = resolve_private_key_file_only(&req.target.private_key_env)?;

        // 2. Prépare un espace éphémère en RAM/tmpfs (mode 0700 / fichiers 0600, nettoyé au Drop).
        let ephemeral = EphemeralSshDir::create(&self.work_dir, &req.target.id)?;
        let key_path = ephemeral.write_secret_file("id_key", &private_key_bytes)?;

        // 3. Épingle strictement l'empreinte d'hôte dans un fichier `known_hosts` éphémère.
        let known_hosts_line = self
            .resolve_pinned_known_host_line(&req.target, req.timeout)
            .await?;
        let known_hosts_path =
            ephemeral.write_secret_file("known_hosts", known_hosts_line.as_bytes())?;

        // 4. Construit la commande distante (avec `cwd` et `sudo -n` si `become: true`).
        let remote_cmd = build_remote_shell_command(
            &req.command,
            req.cwd.as_deref().or(req.target.default_cwd.as_deref()),
            req.become_root,
            &req.target.sudo_command,
        );

        let started = Instant::now();
        let mut cmd = Command::new(&self.ssh_binary);
        cmd.kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg("-i")
            .arg(&key_path)
            .arg("-p")
            .arg(req.target.port.to_string())
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("StrictHostKeyChecking=yes")
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known_hosts_path.display()))
            .arg("-o")
            .arg("GlobalKnownHostsFile=/dev/null")
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("PasswordAuthentication=no")
            .arg("-o")
            .arg("KbdInteractiveAuthentication=no")
            .arg("-o")
            .arg("PubkeyAuthentication=yes")
            .arg("-o")
            .arg("ForwardAgent=no")
            .arg("-o")
            .arg("ForwardX11=no")
            .arg("-o")
            .arg("ClearAllForwardings=yes")
            .arg("-o")
            .arg("PermitLocalCommand=no")
            .arg("-o")
            .arg("RequestTTY=no")
            .arg("-o")
            .arg("ConnectTimeout=10")
            .arg("-o")
            .arg("ServerAliveInterval=15")
            .arg("-o")
            .arg("ServerAliveCountMax=2")
            .arg("--")
            .arg(format!("{}@{}", req.target.user, req.target.host))
            .arg(&remote_cmd);

        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let max_capture =
            u64::try_from(req.max_output_bytes.saturating_mul(2).max(16_384)).unwrap_or(131_072);

        let mut child = cmd.spawn().map_err(|io_err| {
            ExecError::Transport(format!(
                "échec d'invocation de '{}' : {io_err}",
                self.ssh_binary
            ))
        })?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let wait_fut = async {
            let stdout_fut = async {
                let mut buf = Vec::new();
                if let Some(out) = stdout_pipe {
                    let _ = out.take(max_capture).read_to_end(&mut buf).await;
                }
                buf
            };
            let stderr_fut = async {
                let mut buf = Vec::new();
                if let Some(err) = stderr_pipe {
                    let _ = err.take(max_capture).read_to_end(&mut buf).await;
                }
                buf
            };
            let (status_res, stdout_bytes, stderr_bytes) =
                tokio::join!(child.wait(), stdout_fut, stderr_fut);
            status_res.map(|status| (status, stdout_bytes, stderr_bytes))
        };

        let wait_res = tokio::time::timeout(req.timeout, wait_fut).await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match wait_res {
            Ok(Ok((status, stdout_bytes, stderr_bytes))) => {
                let exit_code = status.code().unwrap_or(-1);
                let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
                let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
                Ok(TransportOutput {
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms,
                    timed_out: false,
                })
            }
            Ok(Err(io_err)) => Err(ExecError::Transport(format!(
                "échec d'invocation de '{}' : {io_err}",
                self.ssh_binary
            ))),
            Err(_) => {
                let _ = child.start_kill();
                Ok(TransportOutput {
                    exit_code: 124,
                    stdout: String::new(),
                    stderr: format!(
                        "délai d'exécution dépassé ({} s) sur la cible '{}'",
                        req.timeout.as_secs(),
                        req.target.id
                    ),
                    duration_ms,
                    timed_out: true,
                })
            }
        }
    }

    async fn resolve_pinned_known_host_line(
        &self,
        target: &ExecTargetDef,
        timeout: Duration,
    ) -> Result<String, ExecError> {
        let pinned = target.known_host_fingerprint.trim();
        let host_entry = format_known_hosts_host(&target.host, target.port);

        // Cas 1 : clé publique OpenSSH déjà épinglée dans `exec.yaml`.
        if !pinned.starts_with("SHA256:") {
            let parts: Vec<&str> = pinned.split_whitespace().collect();
            let (key_type, key_b64) = match parts.as_slice() {
                [kt, kb, ..]
                    if kt.starts_with("ssh-")
                        || kt.starts_with("ecdsa-")
                        || kt.starts_with("sk-") =>
                {
                    (*kt, *kb)
                }
                [_h, kt, kb, ..] => (*kt, *kb),
                _ => {
                    return Err(ExecError::Configuration(format!(
                        "known_host_fingerprint invalide pour '{}'",
                        target.id
                    )));
                }
            };
            // Valide que la clé base64 se décode proprement.
            let _ = decode_openssh_key_blob(key_b64)?;
            return Ok(format!("{host_entry} {key_type} {key_b64}\n"));
        }

        // Cas 2 : empreinte `SHA256:<base64>` -> récupère la clé publique via `ssh-keyscan` et vérifie
        // cryptographiquement son empreinte SHA-256 avant de l'écrire dans `known_hosts`.
        let scan_timeout = timeout.min(Duration::from_secs(10));
        let mut scan_cmd = Command::new(&self.keyscan_binary);
        scan_cmd
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg("-p")
            .arg(target.port.to_string())
            .arg("-T")
            .arg("5")
            .arg(&target.host);

        let output = tokio::time::timeout(scan_timeout, scan_cmd.output())
            .await
            .map_err(|_| {
                ExecError::Transport(format!(
                    "timeout ssh-keyscan lors de la vérification d'empreinte pour '{}'",
                    target.id
                ))
            })?
            .map_err(|e| {
                ExecError::Transport(format!(
                    "échec d'exécution de '{}' : {e}",
                    self.keyscan_binary
                ))
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if let [_, key_type, key_b64, ..] = parts.as_slice() {
                if let Ok(actual_fp) = compute_openssh_sha256_fingerprint(key_b64) {
                    if constant_time_eq(
                        actual_fp.trim_end_matches('=').as_bytes(),
                        pinned.trim_end_matches('=').as_bytes(),
                    ) {
                        return Ok(format!("{host_entry} {key_type} {key_b64}\n"));
                    }
                }
            }
        }

        Err(ExecError::HostKeyMismatch {
            target_id: target.id.clone(),
            expected: pinned.to_string(),
        })
    }
}

/// Résout la clé privée SSH **exclusivement** depuis `<env_name>_FILE` (refuse toute variable brute).
pub fn resolve_private_key_file_only(env_name: &str) -> Result<Vec<u8>, ExecError> {
    resolve_private_key_file_only_with(|k| std::env::var(k).ok(), env_name)
}

pub fn resolve_private_key_file_only_with<F>(
    lookup: F,
    env_name: &str,
) -> Result<Vec<u8>, ExecError>
where
    F: Fn(&str) -> Option<String>,
{
    let file_var = format!("{env_name}_FILE");
    let Some(path_str) = lookup(&file_var)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        if lookup(env_name)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
        {
            return Err(ExecError::Configuration(format!(
                "variable brute '{env_name}' refusée par politique Zero Trust : fournissez le chemin via '{file_var}'"
            )));
        }
        return Err(ExecError::Configuration(format!(
            "fichier de clé privée SSH manquant : définissez '{file_var}'"
        )));
    };

    let bytes = std::fs::read(Path::new(&path_str)).map_err(|e| {
        ExecError::Configuration(format!(
            "impossible de lire le fichier clé SSH '{path_str}' référencé par {file_var} : {e}"
        ))
    })?;
    if bytes.is_empty() {
        return Err(ExecError::Configuration(format!(
            "le fichier clé SSH référencé par {file_var} est vide"
        )));
    }
    Ok(bytes)
}

/// Calcule l'empreinte OpenSSH `SHA256:<base64_no_pad>` d'une clé publique encodée en base64.
pub fn compute_openssh_sha256_fingerprint(key_b64: &str) -> Result<String, ExecError> {
    let blob = decode_openssh_key_blob(key_b64)?;
    let digest = Sha256::digest(&blob);
    Ok(format!("SHA256:{}", B64_NO_PAD.encode(digest)))
}

fn decode_openssh_key_blob(key_b64: &str) -> Result<Vec<u8>, ExecError> {
    B64_STANDARD
        .decode(key_b64.trim())
        .or_else(|_| B64_NO_PAD.decode(key_b64.trim()))
        .map_err(|e| {
            ExecError::Configuration(format!("clé publique OpenSSH base64 invalide : {e}"))
        })
}

fn format_known_hosts_host(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

/// Échappe une chaîne pour un argument POSIX shell entre apostrophes simples.
pub fn posix_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_add(2));
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Construit la commande distante envoyée via SSH, en appliquant `cwd` et `sudo -n` si `become: true`.
pub fn build_remote_shell_command(
    command: &str,
    cwd: Option<&str>,
    become_root: bool,
    sudo_command: &str,
) -> String {
    let body = match cwd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(dir) => format!("cd -- {} && {}", posix_single_quote(dir), command),
        None => command.to_string(),
    };
    if become_root {
        format!(
            "{} -- /bin/sh -lc {}",
            sudo_command.trim(),
            posix_single_quote(&body)
        )
    } else {
        body
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct EphemeralSshDir {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl EphemeralSshDir {
    fn create(work_dir: &Path, target_id: &str) -> Result<Self, ExecError> {
        let seq = SSH_EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let safe_target: String = target_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dir = work_dir.join(format!("exec-ssh-{safe_target}-{pid}-{seq}"));
        std::fs::create_dir_all(work_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(&dir)?;
        }
        Ok(Self {
            dir,
            files: Vec::new(),
        })
    }

    fn write_secret_file(&self, name: &str, content: &[u8]) -> Result<PathBuf, ExecError> {
        let path = self.dir.join(name);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(content)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, content)?;
        }
        Ok(path)
    }
}

impl Drop for EphemeralSshDir {
    fn drop(&mut self) {
        for path in &self.files {
            wipe_and_remove(path);
        }
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                wipe_and_remove(&entry.path());
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wipe_and_remove(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() {
            let len = usize::try_from(meta.len()).unwrap_or(0).min(65_536);
            if len > 0 {
                let _ = std::fs::write(path, vec![0u8; len]);
            }
        }
    }
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use tempfile::tempdir;

    use super::{
        build_remote_shell_command, compute_openssh_sha256_fingerprint,
        resolve_private_key_file_only_with,
    };

    #[test]
    fn rejects_raw_env_key_and_requires_file_suffix() {
        let mut env = HashMap::new();
        env.insert(
            "TRIMTAB_EXEC_KEY".to_string(),
            "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
        );
        let err = resolve_private_key_file_only_with(|k| env.get(k).cloned(), "TRIMTAB_EXEC_KEY")
            .expect_err("raw env must fail");
        assert!(err.to_string().contains("_FILE"));

        let dir = tempdir().expect("tempdir");
        let key_file = dir.path().join("ed25519.key");
        std::fs::write(&key_file, b"fake-ed25519-key-material").expect("write");
        env.insert(
            "TRIMTAB_EXEC_KEY_FILE".to_string(),
            key_file.display().to_string(),
        );
        let bytes = resolve_private_key_file_only_with(|k| env.get(k).cloned(), "TRIMTAB_EXEC_KEY")
            .expect("file key ok");
        assert_eq!(bytes, b"fake-ed25519-key-material");
    }

    #[test]
    fn builds_safe_become_and_cwd_shell_commands() {
        let plain = build_remote_shell_command("uptime", None, false, "sudo -n");
        assert_eq!(plain, "uptime");

        let with_cwd = build_remote_shell_command("ls -la", Some("/srv/app's"), false, "sudo -n");
        assert_eq!(with_cwd, "cd -- '/srv/app'\\''s' && ls -la");

        let with_become =
            build_remote_shell_command("systemctl restart app", Some("/srv"), true, "sudo -n");
        assert_eq!(
            with_become,
            "sudo -n -- /bin/sh -lc 'cd -- '\\''/srv'\\'' && systemctl restart app'"
        );
    }

    #[test]
    fn computes_deterministic_openssh_sha256_fingerprint() {
        let fp = compute_openssh_sha256_fingerprint("AAAAC3NzaC1lZDI1NTE5AAAA").expect("fp");
        assert!(fp.starts_with("SHA256:"));
        assert!(fp.len() > 40);
    }
}
