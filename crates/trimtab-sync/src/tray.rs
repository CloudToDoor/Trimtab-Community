//! Icône System Tray native sous Windows (0 dépendance Cargo lourde, 0 `unsafe`, 0 alerte RustSec)
//! s'appuyant sur `System.Windows.Forms.NotifyIcon` intégré à Windows 10/11, avec repli headless
//! propre sous Linux / macOS.

use crate::engine::SyncEngine;

#[cfg(windows)]
pub fn run_tray_event_loop(
    _engine: SyncEngine,
    rt_handle: tokio::runtime::Handle,
    ui_url: String,
    csrf_token: String,
) -> Result<(), String> {
    use std::process::Stdio;
    use tokio::process::Command;

    let parent_pid = std::process::id().to_string();

    // Script PowerShell STA autonome utilisant exclusivement les assemblies intégrées Windows.
    // L'URL et le jeton CSRF sont lus depuis l'env puis immédiatement retirés de l'env (M2)
    // afin qu'aucun processus enfant (explorer.exe) n'en hérite.
    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$uiUrl = $env:TRIMTAB_SYNC_UI_URL
$token = $env:TRIMTAB_SYNC_TRAY_TOKEN
$parentPid = [int]$env:TRIMTAB_SYNC_PARENT_PID
Remove-Item Env:TRIMTAB_SYNC_TRAY_TOKEN -ErrorAction SilentlyContinue

function New-TrimtabIcon([string]$hexAccent) {
  $bmp = New-Object System.Drawing.Bitmap 32, 32
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $bg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 11, 11, 13))
  $pen = New-Object System.Drawing.Pen ([System.Drawing.ColorTranslator]::FromHtml($hexAccent)), 3
  $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
  $accent = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml($hexAccent))
  $g.FillEllipse($bg, 2, 2, 28, 28)
  $g.DrawEllipse($pen, 2, 2, 27, 27)
  $g.FillRectangle($white, 13, 8, 3, 16)
  $pts = [System.Drawing.Point[]]@(
    (New-Object System.Drawing.Point 16, 10),
    (New-Object System.Drawing.Point 23, 16),
    (New-Object System.Drawing.Point 16, 22)
  )
  $g.FillPolygon($accent, $pts)
  $g.Dispose(); $bg.Dispose(); $pen.Dispose(); $white.Dispose(); $accent.Dispose()
  $hIcon = $bmp.GetHicon()
  $icon = [System.Drawing.Icon]::FromHandle($hIcon).Clone()
  $bmp.Dispose()
  return $icon
}

function Invoke-SyncApi([string]$path, [string]$body = '{}') {
  try {
    $headers = @{ 'X-Trimtab-Sync-Token' = $token }
    Invoke-RestMethod -UseBasicParsing -Method Post -Uri ($uiUrl.TrimEnd('/') + $path) -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 5 | Out-Null
  } catch {}
}

$iconOk = New-TrimtabIcon '#8B5CF6'
$iconPaused = New-TrimtabIcon '#94A3B8'
$iconWarn = New-TrimtabIcon '#F59E0B'
$iconAlert = New-TrimtabIcon '#EF4444'

function Limit-TrayText([string]$s) {
  if ($s.Length -le 63) { return $s }
  return $s.Substring(0, 60) + '...'
}

$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = $iconOk
$notify.Text = 'Trimtab Sync — Vaults & Git'
$notify.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miOpen = $menu.Items.Add('Ouvrir Trimtab Sync')
$miSync = $menu.Items.Add('Tout synchroniser maintenant')
$miPause = $menu.Items.Add('Mettre en pause globale')
$menu.Items.Add('-') | Out-Null
$miQuit = $menu.Items.Add('Quitter Trimtab Sync')
$notify.ContextMenuStrip = $menu

$script:globalPaused = $false
$script:consecutiveFailures = 0

$miOpen.Add_Click({ Start-Process explorer.exe $uiUrl })
$notify.Add_MouseClick({
  param($s, $e)
  if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
    Start-Process explorer.exe $uiUrl
  }
})
$miSync.Add_Click({ Invoke-SyncApi '/api/sync-all' '{}' })
$miPause.Add_Click({
  $next = -not $script:globalPaused
  $json = if ($next) { '{"paused":true}' } else { '{"paused":false}' }
  Invoke-SyncApi '/api/global-pause' $json
})
$miQuit.Add_Click({
  $notify.Visible = $false
  $notify.Dispose()
  [System.Windows.Forms.Application]::Exit()
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000
$timer.Add_Tick({
  if ($parentPid -gt 0 -and -not (Get-Process -Id $parentPid -ErrorAction SilentlyContinue)) {
    $notify.Visible = $false
    $notify.Dispose()
    [System.Windows.Forms.Application]::Exit()
    return
  }
  try {
    $h = Invoke-RestMethod -UseBasicParsing -Method Get -Uri ($uiUrl.TrimEnd('/') + '/healthz') -TimeoutSec 3
    $script:consecutiveFailures = 0
    $script:globalPaused = [bool]$h.global_paused
    $miPause.Text = if ($script:globalPaused) { 'Reprendre la synchronisation' } else { 'Mettre en pause globale' }
    if ($h.alerts_count -gt 0 -or $h.fleet_alert_level -eq 'critical') {
      $notify.Icon = $iconAlert
      if ($h.fleet_alert_level -eq 'critical' -and $h.fleet_alert_summary) {
        $notify.Text = Limit-TrayText ("Trimtab Bridge — " + $h.fleet_alert_summary)
      } else {
        $notify.Text = Limit-TrayText ("Trimtab Sync — $($h.alerts_count) alerte(s)")
      }
    } elseif ($h.fleet_alerts_count -gt 0) {
      $notify.Icon = $iconWarn
      $msg = if ($h.fleet_alert_summary) { "Trimtab Bridge — " + $h.fleet_alert_summary } else { "Trimtab Bridge — $($h.fleet_alerts_count) alerte(s)" }
      $notify.Text = Limit-TrayText $msg
    } elseif ($script:globalPaused) {
      $notify.Icon = $iconPaused
      $notify.Text = 'Trimtab Sync — En pause globale'
    } else {
      $notify.Icon = $iconOk
      $notify.Text = Limit-TrayText ("Trimtab Sync — $($h.targets_count) cible(s) active(s)")
    }
  } catch {
    $script:consecutiveFailures += 1
    if ($script:consecutiveFailures -ge 3) {
      $notify.Visible = $false
      $notify.Dispose()
      [System.Windows.Forms.Application]::Exit()
    }
  }
})
$timer.Start()

[System.Windows.Forms.Application]::Run()
"#;

    rt_handle.block_on(async move {
        let mut cmd = Command::new("powershell.exe");
        crate::windows::apply_no_window(&mut cmd);
        let mut child = cmd
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-STA",
                "-WindowStyle",
                "Hidden",
                "-Command",
                ps_script,
            ])
            .env("TRIMTAB_SYNC_UI_URL", &ui_url)
            .env("TRIMTAB_SYNC_TRAY_TOKEN", &csrf_token)
            .env("TRIMTAB_SYNC_PARENT_PID", &parent_pid)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("impossible de démarrer l'icône System Tray Windows : {e}"))?;

        tokio::select! {
            _ = child.wait() => Ok(()),
            _ = tokio::signal::ctrl_c() => {
                let _ = child.kill().await;
                Ok(())
            }
        }
    })
}

#[cfg(not(windows))]
pub fn run_tray_event_loop(
    _engine: SyncEngine,
    rt_handle: tokio::runtime::Handle,
    _ui_url: String,
    _csrf_token: String,
) -> Result<(), String> {
    rt_handle.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    Ok(())
}
