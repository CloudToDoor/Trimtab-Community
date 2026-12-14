use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{
    slugify_id, SyncMode, SyncTarget, TargetKind, DEFAULT_DEBOUNCE_SECS,
    DEFAULT_VAULT_INTERVAL_SECS,
};

pub const AUTOSTART_TASK_NAME: &str = "TrimtabSyncCompanion";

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
        let out = tokio::process::Command::new("powershell.exe")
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
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let mut parsed = parse_scheduled_tasks_json(&String::from_utf8_lossy(&out.stdout));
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
        let out = tokio::process::Command::new("schtasks.exe")
            .args(["/Change", "/TN", &clean, "/DISABLE"])
            .output()
            .await
            .map_err(|e| format!("impossible de lancer schtasks : {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "échec désactivation tâche '{}' : {}",
                clean,
                String::from_utf8_lossy(&out.stderr).trim()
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
        let out = tokio::process::Command::new("schtasks.exe")
            .args(["/Delete", "/TN", &clean, "/F"])
            .output()
            .await
            .map_err(|e| format!("impossible de lancer schtasks : {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "échec suppression tâche '{}' : {}",
                clean,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
}

/// Vérifie l'état du démarrage automatique unique `TrimtabSyncCompanion`.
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
        let out = tokio::process::Command::new("schtasks.exe")
            .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
            .output()
            .await;
        let enabled = matches!(out, Ok(ref o) if o.status.success());
        AutostartStatus {
            supported: true,
            enabled,
            task_name: AUTOSTART_TASK_NAME.to_string(),
            detail: if enabled {
                "Une seule tâche d'ouverture de session Windows lance trimtab-sync en barre des tâches.".to_string()
            } else {
                "Non activé — activez pour remplacer définitivement les tâches planifiées par projet.".to_string()
            },
        }
    }
}

/// Active ou désactive le démarrage automatique unique de `trimtab-sync.exe` à l'ouverture de session Windows.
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
            let tr = format!("\"{exe_str}\"");
            let out = tokio::process::Command::new("schtasks.exe")
                .args([
                    "/Create",
                    "/TN",
                    AUTOSTART_TASK_NAME,
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "LIMITED",
                    "/TR",
                    &tr,
                    "/F",
                ])
                .output()
                .await
                .map_err(|e| format!("impossible de lancer schtasks : {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "échec activation démarrage auto : {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        } else {
            let current = get_autostart_status().await;
            if current.enabled {
                let out = tokio::process::Command::new("schtasks.exe")
                    .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                    .output()
                    .await
                    .map_err(|e| format!("impossible de lancer schtasks : {e}"))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(format!("échec désactivation démarrage auto : {stderr}"));
                }
            }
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
}
