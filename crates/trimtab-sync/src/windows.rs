use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{
    slugify_id, SyncMode, SyncTarget, TargetKind, DEFAULT_DEBOUNCE_SECS,
    DEFAULT_VAULT_INTERVAL_SECS,
};

pub const AUTOSTART_TASK_NAME: &str = "TrimtabSyncCompanion";
pub const AUTOSTART_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Applique `CREATE_NO_WINDOW` (`0x08000000`) sur tout sous-processus Windows afin d'éviter
/// tout flash de fenêtre console (`git.exe`, `powershell.exe`, `schtasks.exe`, `reg.exe`, `trimtab.exe`).
pub fn apply_no_window(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Table OEM CP850 (0x80..=0xFF) utilisée par les outils console Windows (`reg.exe`, `schtasks.exe`)
/// sur les postes francophones / Europe occidentale.
const CP850_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ', 'Æ',
    'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', 'ø', '£', 'Ø', '×', 'ƒ', 'á', 'í', 'ó', 'ú', 'ñ', 'Ñ',
    'ª', 'º', '¿', '®', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', 'Á', 'Â', 'À', '©',
    '╣', '║', '╗', '╝', '¢', '¥', '┐', '└', '┴', '┬', '├', '─', '┼', 'ã', 'Ã', '╚', '╔', '╩', '╦',
    '╠', '═', '╬', '¤', 'ð', 'Ð', 'Ê', 'Ë', 'È', 'ı', 'Í', 'Î', 'Ï', '┘', '┌', '█', '▄', '¦', 'Ì',
    '▀', 'Ó', 'ß', 'Ô', 'Ò', 'õ', 'Õ', 'µ', 'þ', 'Þ', 'Ú', 'Û', 'Ù', 'ý', 'Ý', '¯', '´',
    '\u{00AD}', '±', '‗', '¾', '¶', '§', '÷', '¸', '°', '¨', '·', '¹', '³', '²', '■', '\u{00A0}',
];

/// Décode proprement une sortie stdout/stderr Windows : UTF-8 en priorité (avec retrait du BOM),
/// puis repli OEM CP850 afin de préserver les accents français (`Accès refusé`, etc.).
pub fn decode_windows_output(bytes: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.trim_start_matches('\u{FEFF}').to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b < 0x80 {
            out.push(char::from(b));
        } else {
            let idx = usize::from(b - 0x80);
            out.push(CP850_HIGH.get(idx).copied().unwrap_or('\u{FFFD}'));
        }
    }
    out
}

/// Extrait la valeur `REG_SZ` retournée par `reg.exe query <clé> /v <nom>`.
pub fn parse_reg_query_value(stdout: &str, value_name: &str) -> Option<String> {
    let needle = value_name.to_ascii_lowercase();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with(&needle) {
            if let Some(pos) = trimmed.find("REG_SZ") {
                let val = trimmed.get(pos + "REG_SZ".len()..)?.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedWindowsTask {
    pub task_name: String,
    pub state: String,
    pub execute: String,
    pub arguments: String,
    pub script_path: Option<String>,
    pub detected_work_tree: Option<String>,
    pub detected_git_dir: Option<String>,
    pub detected_project_id: Option<String>,
    pub last_run_time: Option<String>,
    pub next_run_time: Option<String>,
    pub already_imported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub task_name: String,
    pub detail: String,
}

/// Retourne `true` si la gestion native des tâches planifiées Windows est disponible sur cet OS.
pub fn is_windows_platform() -> bool {
    cfg!(windows)
}

/// Valide un nom de tâche planifiée Windows avant toute commande `schtasks` / PowerShell
/// (anti-injection : uniquement caractères alphanumériques, `-`, `_`, `.`, espace).
pub fn validate_windows_task_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err("nom de tâche Windows invalide".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
    {
        return Err(format!(
            "caractère interdit dans le nom de tâche Windows : '{trimmed}'"
        ));
    }
    Ok(trimmed.to_string())
}

/// Parse la sortie JSON (objet unique ou tableau) de `Get-ScheduledTask` filtrée sur `Trimtab*`.
pub fn parse_scheduled_tasks_json(raw_json: &str) -> Vec<DetectedWindowsTask> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let val: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => Vec::new(),
    };

    let mut out = Vec::new();
    for item in items {
        let task_name = item
            .get("TaskName")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if task_name.is_empty() || task_name.eq_ignore_ascii_case(AUTOSTART_TASK_NAME) {
            continue;
        }
        let state = item
            .get("State")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_i64().map(map_task_state_code))
            })
            .unwrap_or_else(|| "Unknown".to_string());
        let execute = item
            .get("Execute")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let arguments = item
            .get("Arguments")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let last_run_time = item
            .get("LastRunTime")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let next_run_time = item
            .get("NextRunTime")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let script_path = extract_file_argument(&arguments);
        let (detected_git_dir, detected_work_tree) = script_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|content| extract_vault_paths_from_script(&content))
            .unwrap_or((None, None));
        let detected_project_id = infer_project_id(&task_name, script_path.as_deref());

        out.push(DetectedWindowsTask {
            task_name,
            state,
            execute,
            arguments,
            script_path,
            detected_work_tree,
            detected_git_dir,
            detected_project_id,
            last_run_time,
            next_run_time,
            already_imported: false,
        });
    }
    out
}

fn map_task_state_code(code: i64) -> String {
    match code {
        1 => "Disabled".to_string(),
        2 => "Queued".to_string(),
        3 => "Ready".to_string(),
        4 => "Running".to_string(),
        _ => "Unknown".to_string(),
    }
}

/// Extrait le chemin suivant `-File "..."` dans les arguments d'une tâche PowerShell.
pub fn extract_file_argument(arguments: &str) -> Option<String> {
    let lower = arguments.to_ascii_lowercase();
    let idx = lower.find("-file")?;
    let after = arguments.get(idx + 5..)?.trim_start();
    if let Some(quoted) = after.strip_prefix('"') {
        let end = quoted.find('"')?;
        let val = quoted.get(..end)?.trim();
        return (!val.is_empty()).then(|| val.to_string());
    }
    if let Some(quoted) = after.strip_prefix('\'') {
        let end = quoted.find('\'')?;
        let val = quoted.get(..end)?.trim();
        return (!val.is_empty()).then(|| val.to_string());
    }
    let val = after.split_whitespace().next()?.trim();
    (!val.is_empty()).then(|| val.to_string())
}

/// Extrait `(--git-dir, --work-tree)` depuis un script `.ps1` ou `.sh` généré par Trimtab.
pub fn extract_vault_paths_from_script(script_content: &str) -> (Option<String>, Option<String>) {
    let git_dir = extract_flag_value(script_content, "--git-dir=");
    let work_tree = extract_flag_value(script_content, "--work-tree=");
    (git_dir, work_tree)
}

fn extract_flag_value(content: &str, flag: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(pos) = line.find(flag) {
            let after = line.get(pos + flag.len()..)?;
            let raw = if let Some(rest) = after.strip_prefix('\'') {
                let end = rest.find('\'')?;
                rest.get(..end)?
            } else if let Some(rest) = after.strip_prefix('"') {
                let end = rest.find('"')?;
                rest.get(..end)?
            } else {
                after.split_whitespace().next()?
            };
            let cleaned = raw.trim();
            if !cleaned.is_empty() && !cleaned.starts_with('$') {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn infer_project_id(task_name: &str, script_path: Option<&str>) -> Option<String> {
    for prefix in [
        "TrimtabVaultSync-",
        "TrimtabSync-",
        "Trimtab-",
        "trimtab-vault-",
    ] {
        if let Some(rest) = task_name.strip_prefix(prefix) {
            let clean = rest.trim();
            if !clean.is_empty() {
                return Some(slugify_id(clean));
            }
        }
    }
    if let Some(path) = script_path {
        if let Some(stem) = Path::new(path).file_stem().and_then(|s| s.to_str()) {
            if let Some(rest) = stem.strip_prefix("sync-") {
                let clean = rest.trim();
                if !clean.is_empty() {
                    return Some(slugify_id(clean));
                }
            }
        }
    }
    None
}

/// Construit une `SyncTarget` prête à enregistrer à partir d'une tâche Windows détectée.
pub fn build_target_from_windows_task(task: &DetectedWindowsTask) -> Result<SyncTarget, String> {
    let work_tree = task.detected_work_tree.clone().ok_or_else(|| {
        format!(
            "impossible de détecter le dossier --work-tree dans la tâche '{}'",
            task.task_name
        )
    })?;
    let project_id = task
        .detected_project_id
        .clone()
        .unwrap_or_else(|| slugify_id(&task.task_name));
    let kind = if task.detected_git_dir.is_some() {
        TargetKind::Vault
    } else {
        TargetKind::Repo
    };
    let id = if kind == TargetKind::Vault {
        slugify_id(&format!("vault-{project_id}"))
    } else {
        slugify_id(&format!("repo-{project_id}"))
    };
    let name = if kind == TargetKind::Vault {
        format!("Vault {project_id}")
    } else {
        format!("Dépôt {project_id}")
    };

    Ok(SyncTarget {
        id,
        name,
        kind,
        work_tree,
        git_dir: task.detected_git_dir.clone(),
        remote: "origin".to_string(),
        branch: "main".to_string(),
        mode: SyncMode::default_for(kind),
        interval_secs: DEFAULT_VAULT_INTERVAL_SECS,
        watch_fs: true,
        debounce_secs: DEFAULT_DEBOUNCE_SECS,
        paused: false,
        project_id: Some(project_id),
        remote_server_id: None,
        vault_id: None,
        notify_remote_refresh: true,
        imported_from_task: Some(task.task_name.clone()),
    })
}

/// Liste les tâches planifiées Windows contenant `Trimtab` (vide sous Linux/macOS).
pub async fn list_windows_trimtab_tasks(
    imported_names: &[String],
) -> Result<Vec<DetectedWindowsTask>, String> {
    #[cfg(not(windows))]
    {
        let _ = imported_names;
        Ok(Vec::new())
    }
    #[cfg(windows)]
    {
        let ps = r#"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like '*Trimtab*' }
$result = foreach ($t in $tasks) {
  $act = $t.Actions | Select-Object -First 1
  $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
  [PSCustomObject]@{
    TaskName = $t.TaskName
    State = "$($t.State)"
    Execute = if ($act) { "$($act.Execute)" } else { "" }
    Arguments = if ($act) { "$($act.Arguments)" } else { "" }
    LastRunTime = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $info.LastRunTime.ToString("o") } else { "" }
    NextRunTime = if ($info -and $info.NextRunTime -and $info.NextRunTime.Year -gt 2000) { $info.NextRunTime.ToString("o") } else { "" }
  }
}
if ($result) { $result | ConvertTo-Json -Depth 3 } else { "[]" }
"#;
        let mut cmd = tokio::process::Command::new("powershell.exe");
        apply_no_window(&mut cmd);
        let out = cmd
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                ps,
            ])
            .output()
            .await
            .map_err(|e| format!("impossible d'interroger le Planificateur Windows : {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "lecture des tâches planifiées en échec : {}",
                decode_windows_output(&out.stderr).trim()
            ));
        }
        let mut parsed = parse_scheduled_tasks_json(&decode_windows_output(&out.stdout));
        for task in &mut parsed {
            task.already_imported = imported_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&task.task_name));
        }
        Ok(parsed)
    }
}

/// Désactive une tâche planifiée Windows `Trimtab*` existante (action non destructive, réversible).
pub async fn disable_windows_task(task_name: &str) -> Result<(), String> {
    let clean = validate_windows_task_name(task_name)?;
    if !clean.to_ascii_lowercase().contains("trimtab")
        || clean.eq_ignore_ascii_case(AUTOSTART_TASK_NAME)
    {
        return Err(format!(
            "sécurité : seule une ancienne tâche planifiée Trimtab* peut être désactivée ('{clean}' refusée)"
        ));
    }
    #[cfg(not(windows))]
    {
        let _ = clean;
        Err("la gestion des tâches planifiées n'est disponible que sous Windows".to_string())
    }
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("schtasks.exe");
        apply_no_window(&mut cmd);
        let out = cmd
            .args(["/Change", "/TN", &clean, "/DISABLE"])
            .output()
            .await
            .map_err(|e| format!("impossible de lancer schtasks : {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "échec désactivation tâche '{}' : {}",
                clean,
                decode_windows_output(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}

/// Supprime explicitement une ancienne tâche planifiée Windows `Trimtab*` (uniquement sur clic utilisateur confirmé).
pub async fn delete_windows_task(task_name: &str) -> Result<(), String> {
    let clean = validate_windows_task_name(task_name)?;
    if !clean.to_ascii_lowercase().contains("trimtab")
        || clean.eq_ignore_ascii_case(AUTOSTART_TASK_NAME)
    {
        return Err(format!(
            "sécurité : seule une ancienne tâche planifiée Trimtab* peut être supprimée ('{clean}' refusée)"
        ));
    }
    #[cfg(not(windows))]
    {
        Err("la gestion des tâches planifiées n'est disponible que sous Windows".to_string())
    }
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("schtasks.exe");
        apply_no_window(&mut cmd);
        let out = cmd
            .args(["/Delete", "/TN", &clean, "/F"])
            .output()
            .await
            .map_err(|e| format!("impossible de lancer schtasks : {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "échec suppression tâche '{}' : {}",
                clean,
                decode_windows_output(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}

/// Vérifie l'état du démarrage automatique unique `TrimtabSyncCompanion` via la clé registre
/// utilisateur `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (sans élévation UAC).
pub async fn get_autostart_status() -> AutostartStatus {
    #[cfg(not(windows))]
    {
        AutostartStatus {
            supported: false,
            enabled: false,
            task_name: AUTOSTART_TASK_NAME.to_string(),
            detail: "Démarrage automatique natif géré sous Windows (sur Linux/macOS, utilisez systemd --user ou launchd).".to_string(),
        }
    }
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("reg.exe");
        apply_no_window(&mut cmd);
        let out = cmd
            .args(["query", AUTOSTART_REG_KEY, "/v", AUTOSTART_TASK_NAME])
            .output()
            .await;
        let (enabled, reg_value) = match out {
            Ok(ref o) if o.status.success() => {
                let stdout = decode_windows_output(&o.stdout);
                (true, parse_reg_query_value(&stdout, AUTOSTART_TASK_NAME))
            }
            _ => (false, None),
        };
        let detail = if enabled {
            if let Some(val) = reg_value {
                format!(
                    "Actif via registre utilisateur ({AUTOSTART_REG_KEY}\\{AUTOSTART_TASK_NAME}, sans UAC) : {val}"
                )
            } else {
                format!(
                    "Actif via registre utilisateur ({AUTOSTART_REG_KEY}\\{AUTOSTART_TASK_NAME}, sans UAC)."
                )
            }
        } else {
            let mut legacy_cmd = tokio::process::Command::new("schtasks.exe");
            apply_no_window(&mut legacy_cmd);
            let legacy_present = matches!(
                legacy_cmd
                    .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
                    .output()
                    .await,
                Ok(ref o) if o.status.success()
            );
            if legacy_present {
                "Ancienne tâche planifiée TrimtabSyncCompanion détectée — activez pour migrer vers la clé registre utilisateur HKCU (sans UAC).".to_string()
            } else {
                "Non activé — activez pour lancer trimtab-sync automatiquement à l'ouverture de session (registre utilisateur HKCU, sans UAC).".to_string()
            }
        };
        AutostartStatus {
            supported: true,
            enabled,
            task_name: AUTOSTART_TASK_NAME.to_string(),
            detail,
        }
    }
}

/// Active ou désactive le démarrage automatique unique de `trimtab-sync.exe` à l'ouverture de
/// session Windows via la clé registre utilisateur `HKCU\...\Run\TrimtabSyncCompanion` (zéro UAC).
pub async fn set_autostart_enabled(enabled: bool) -> Result<AutostartStatus, String> {
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("le démarrage automatique Windows n'est disponible que sous Windows".to_string())
    }
    #[cfg(windows)]
    {
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("impossible de localiser l'exécutable courant : {e}"))?;
            let exe_str = exe.display().to_string();
            let reg_val = format!("\"{exe_str}\"");
            let mut cmd = tokio::process::Command::new("reg.exe");
            apply_no_window(&mut cmd);
            let out = cmd
                .args([
                    "add",
                    AUTOSTART_REG_KEY,
                    "/v",
                    AUTOSTART_TASK_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &reg_val,
                    "/f",
                ])
                .output()
                .await
                .map_err(|e| format!("impossible de lancer reg.exe : {e}"))?;
            if !out.status.success() {
                let err_txt = decode_windows_output(&out.stderr);
                let detail = if err_txt.trim().is_empty() {
                    decode_windows_output(&out.stdout)
                } else {
                    err_txt
                };
                return Err(format!(
                    "échec activation démarrage auto : {}",
                    detail.trim()
                ));
            }
            // Nettoyage best-effort d'une éventuelle ancienne tâche planifiée TrimtabSyncCompanion
            let mut cleanup = tokio::process::Command::new("schtasks.exe");
            apply_no_window(&mut cleanup);
            let _ = cleanup
                .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                .output()
                .await;
        } else {
            let current = get_autostart_status().await;
            if current.enabled {
                let mut cmd = tokio::process::Command::new("reg.exe");
                apply_no_window(&mut cmd);
                let out = cmd
                    .args(["delete", AUTOSTART_REG_KEY, "/v", AUTOSTART_TASK_NAME, "/f"])
                    .output()
                    .await
                    .map_err(|e| format!("impossible de lancer reg.exe : {e}"))?;
                if !out.status.success() {
                    let err_txt = decode_windows_output(&out.stderr);
                    let detail = if err_txt.trim().is_empty() {
                        decode_windows_output(&out.stdout)
                    } else {
                        err_txt
                    };
                    return Err(format!(
                        "échec désactivation démarrage auto : {}",
                        detail.trim()
                    ));
                }
            }
            // Nettoyage best-effort d'une éventuelle ancienne tâche planifiée TrimtabSyncCompanion
            let mut cleanup = tokio::process::Command::new("schtasks.exe");
            apply_no_window(&mut cleanup);
            let _ = cleanup
                .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                .output()
                .await;
        }
        Ok(get_autostart_status().await)
    }
}

/// Ouvre une URL loopback locale ou un dossier local absolu dans l'explorateur/navigateur système.
pub fn open_in_system(target: &str) -> Result<(), String> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || crate::config::is_unc_path(trimmed)
    {
        return Err("cible d'ouverture invalide ou chemin UNC refusé".to_string());
    }
    let is_loopback_url = trimmed.starts_with("http://127.0.0.1:")
        || trimmed.starts_with("http://localhost:")
        || trimmed.starts_with("http://[::1]:");
    if !is_loopback_url && !Path::new(trimmed).is_dir() {
        return Err("seul un dossier local existant ou l'URL locale peut être ouvert".to_string());
    }
    #[cfg(windows)]
    {
        // explorer.exe gère dossiers locaux et URLs http://127.0.0.1 sans passer par cmd.exe
        std::process::Command::new("explorer.exe")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("impossible d'ouvrir '{trimmed}' : {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("--")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("impossible d'ouvrir '{trimmed}' : {e}"))?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg("--")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("impossible d'ouvrir '{trimmed}' : {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scheduled_tasks_and_extracts_vault_paths() {
        let script = r#"
$ErrorActionPreference = 'Stop'
git --git-dir='C:\Users\Thibaut\.trimtab-vault-git\chalet.git' --work-tree='C:\Users\Thibaut\Mon Drive\Chalet Obsidian' add -A
"#;
        let (gd, wt) = extract_vault_paths_from_script(script);
        assert_eq!(
            gd.as_deref(),
            Some(r"C:\Users\Thibaut\.trimtab-vault-git\chalet.git")
        );
        assert_eq!(
            wt.as_deref(),
            Some(r"C:\Users\Thibaut\Mon Drive\Chalet Obsidian")
        );

        let json = r#"[
          {
            "TaskName": "TrimtabVaultSync-chalet",
            "State": "Ready",
            "Execute": "powershell.exe",
            "Arguments": "-NoProfile -WindowStyle Hidden -File \"C:\\Users\\Thibaut\\.trimtab-vault-git\\sync-chalet.ps1\""
          },
          {
            "TaskName": "TrimtabSyncCompanion",
            "State": "Ready",
            "Execute": "trimtab-sync.exe",
            "Arguments": ""
          }
        ]"#;
        let tasks = parse_scheduled_tasks_json(json);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].task_name, "TrimtabVaultSync-chalet");
        assert_eq!(tasks[0].detected_project_id.as_deref(), Some("chalet"));
        assert_eq!(
            tasks[0].script_path.as_deref(),
            Some(r"C:\Users\Thibaut\.trimtab-vault-git\sync-chalet.ps1")
        );
    }

    #[test]
    fn decodes_windows_cp850_french_errors_and_parses_reg_query() {
        // "ERREUR : Accès refusé." encodé en OEM CP850 (0x8A = è, 0x82 = é)
        let cp850_bytes = b"ERREUR : Acc\x8as refus\x82.";
        assert_eq!(decode_windows_output(cp850_bytes), "ERREUR : Accès refusé.");

        // UTF-8 avec BOM préservé proprement
        let utf8_bom = "\u{FEFF}Accès refusé — clé introuvable".as_bytes();
        assert_eq!(
            decode_windows_output(utf8_bom),
            "Accès refusé — clé introuvable"
        );

        let reg_out = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
    TrimtabSyncCompanion    REG_SZ    "D:\Outils\trimtab-sync-windows-x86_64.exe"
"#;
        assert_eq!(
            parse_reg_query_value(reg_out, AUTOSTART_TASK_NAME).as_deref(),
            Some(r#""D:\Outils\trimtab-sync-windows-x86_64.exe""#)
        );
    }
}
