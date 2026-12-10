import { spawn } from "node:child_process";
const SCRIPT = String.raw`
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$exe = $env:SAW_TRAY_EXE
$base = $env:SAW_TRAY_BASE
$url = $env:SAW_TRAY_URL
$token = $env:SAW_TRAY_TOKEN
$title = $env:SAW_TRAY_TITLE
$openLabel = $env:SAW_TRAY_OPEN
$logPath = $env:SAW_TRAY_LOG
$exitPath = $env:SAW_TRAY_EXIT_PATH
$watchPid = [int]$env:SAW_TRAY_PID

$icon = $null
try { $icon = [System.Drawing.Icon]::ExtractAssociatedIcon($exe) } catch {}
if ($null -eq $icon) { $icon = [System.Drawing.SystemIcons]::Shield }

$ni = New-Object System.Windows.Forms.NotifyIcon
$ni.Icon = $icon
$ni.Text = $title
$ni.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$open = $menu.Items.Add($openLabel)
$open.add_Click({ Start-Process $script:url })
if ($logPath -ne '') {
  $log = $menu.Items.Add('查看日志')
  $log.add_Click({ Start-Process notepad.exe $script:logPath })
}
$exit = $menu.Items.Add('退出')
$exit.add_Click({
  try {
    if ($script:exitPath -ne '') {
      Invoke-WebRequest -Uri ($script:base + $script:exitPath) -Method POST -Headers @{ 'x-console-token' = $script:token } -UseBasicParsing -TimeoutSec 3 | Out-Null
    }
  } catch {}
  Start-Sleep -Milliseconds 600
  Stop-Process -Id $script:watchPid -Force
  $script:ni.Visible = $false
  [System.Windows.Forms.Application]::Exit()
})

$ni.ContextMenuStrip = $menu
$ni.add_DoubleClick({ Start-Process $script:url })
$ni.ShowBalloonTip(4000, $title, '已在后台运行，双击托盘图标打开', [System.Windows.Forms.ToolTipIcon]::Info)

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 2000
$timer.add_Tick({
  if (-not (Get-Process -Id $script:watchPid -ErrorAction SilentlyContinue)) {
    $script:ni.Visible = $false
    [System.Windows.Forms.Application]::Exit()
  }
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
$ni.Dispose()
`;
let current = null;
function startTray(options = {}) {
  if (process.platform !== "win32") return null;
  if (process.env.SAW_DISABLE_TRAY === "1") return null;
  const { exePath, baseUrl, url, token, title, openLabel } = options;
  if (!exePath || !baseUrl || !url || !token || !title) return null;
  try {
    const encoded = Buffer.from(SCRIPT, "utf16le").toString("base64");
    const child = spawn("powershell.exe", [
      "-NoProfile",
      "-NonInteractive",
      "-STA",
      "-ExecutionPolicy",
      "Bypass",
      "-WindowStyle",
      "Hidden",
      "-EncodedCommand",
      encoded
    ], {
      env: {
        ...process.env,
        SAW_TRAY_EXE: exePath,
        SAW_TRAY_BASE: baseUrl,
        SAW_TRAY_URL: url,
        SAW_TRAY_TOKEN: token,
        SAW_TRAY_TITLE: title,
        SAW_TRAY_OPEN: openLabel,
        SAW_TRAY_LOG: options.logPath || "",
        SAW_TRAY_EXIT_PATH: options.exitPath || "",
        SAW_TRAY_PID: String(process.pid)
      },
      stdio: "ignore",
      windowsHide: true,
      detached: false
    });
    child.on("error", () => {
    });
    child.unref();
    current = child;
    return child;
  } catch {
    return null;
  }
}
function trayPid() {
  return current?.pid || null;
}
export {
  startTray,
  trayPid
};
