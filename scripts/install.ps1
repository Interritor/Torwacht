# Torwacht installieren bzw. aktualisieren (als Administrator ausführen).
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Was passiert:
#  1. Programmdateien nach C:\Program Files\Torwacht (nur Administratoren können sie ändern)
#  2. Windows-Dienst „Torwacht“ (startet automatisch, läuft als SYSTEM, startet nach Absturz neu)
#  3. Aufgabe „Torwacht“: startet die Oberfläche bei der Anmeldung mit höchsten Rechten – ohne UAC-Abfrage
#  4. Startmenü-Verknüpfung
# Beim allerersten Dienststart legt Torwacht einen Schnappschuss „Vor Torwacht“ der kompletten Firewall an.
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Bitte als Administrator ausführen – starte neu mit Administratorrechten …'
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

$src = $PSScriptRoot
$dest = Join-Path $env:ProgramFiles 'Torwacht'
$svcName = 'Torwacht'
$exeUi = Join-Path $dest 'Torwacht.exe'
$exeSvc = Join-Path $dest 'torwacht-dienst.exe'

foreach ($f in 'Torwacht.exe', 'torwacht-dienst.exe') {
    if (-not (Test-Path (Join-Path $src $f))) { throw "$f fehlt neben install.ps1 – zuerst build.ps1 ausführen." }
}

Write-Host '1/5  Laufende Torwacht-Teile beenden …'
Get-Process -Name 'Torwacht' -ErrorAction SilentlyContinue | Stop-Process -Force
$svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service -Name $svcName -Force; Start-Sleep -Seconds 1 }

Write-Host "2/5  Dateien nach $dest kopieren …"
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item (Join-Path $src 'Torwacht.exe'), (Join-Path $src 'torwacht-dienst.exe') $dest -Force
foreach ($f in 'deinstall.ps1', 'LIESMICH.txt') { if (Test-Path (Join-Path $src $f)) { Copy-Item (Join-Path $src $f) $dest -Force } }

Write-Host '3/5  Dienst einrichten …'
if (-not $svc) {
    New-Service -Name $svcName -BinaryPathName "`"$exeSvc`"" -DisplayName 'Torwacht' -StartupType Automatic `
        -Description 'Torwacht: steuert die Windows-Firewall, fragt bei unbekannten Programmen nach und meldet fremde Regeländerungen.' | Out-Null
}
# Nach Absturz neu starten (5 s, 5 s, 30 s)
& sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
Start-Service -Name $svcName

Write-Host '4/5  Oberfläche bei Anmeldung starten (Aufgabe mit höchsten Rechten) …'
$user = "$env:USERDOMAIN\$env:USERNAME"
$action = New-ScheduledTaskAction -Execute $exeUi -Argument '--tray'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$prin = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'Torwacht' -Action $action -Trigger $trigger -Principal $prin -Settings $set -Force | Out-Null

Write-Host '5/5  Startmenü-Verknüpfung …'
$lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Torwacht.lnk'
$sh = New-Object -ComObject WScript.Shell
$s = $sh.CreateShortcut($lnk)
$s.TargetPath = $exeUi
$s.WorkingDirectory = $dest
$s.Description = 'Torwacht – Firewall-Steuerung'
$s.Save()

Start-ScheduledTask -TaskName 'Torwacht'
Write-Host ''
Write-Host 'Torwacht ist installiert und läuft.' -ForegroundColor Green
Write-Host 'Torwacht startet im Modus „Vieles erlauben“ – es wird also nichts gesperrt, was vorher ging.'
Write-Host 'Empfehlung: In der Übersicht den Lernmodus starten, normal weiterarbeiten; danach fragt Torwacht nur noch bei Neuem.'
if (Get-Service -Name 'Windows10FirewallService' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') {
    Write-Host ''
    Write-Host 'Hinweis: Windows10FirewallControl läuft noch. Sobald Torwacht eingerichtet ist, das alte Tool deinstallieren.' -ForegroundColor Yellow
}
