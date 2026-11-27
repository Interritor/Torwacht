# Torwacht entfernen (als Administrator ausführen).
#   powershell -ExecutionPolicy Bypass -File deinstall.ps1
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

$dest = Join-Path $env:ProgramFiles 'Torwacht'
$data = Join-Path $env:ProgramData 'Torwacht'

Write-Host 'Was soll mit der Firewall passieren?'
Write-Host '  [1] Torwacht-Regeln entfernen, ausgehenden Verkehr wieder erlauben (Windows-Standard)  – empfohlen'
Write-Host '  [2] Zustand von vor der Installation wiederherstellen (Schnappschuss „Vor Torwacht“)'
Write-Host '  [3] Firewall so lassen, wie sie ist'
$choice = Read-Host 'Auswahl (1/2/3)'

Get-Process -Name 'Torwacht' -ErrorAction SilentlyContinue | Stop-Process -Force
if (Get-Service -Name 'Torwacht' -ErrorAction SilentlyContinue) {
    Stop-Service -Name 'Torwacht' -Force -ErrorAction SilentlyContinue
    & sc.exe delete Torwacht | Out-Null
}
Unregister-ScheduledTask -TaskName 'Torwacht' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath('Programs')) 'Torwacht.lnk') -ErrorAction SilentlyContinue

switch ($choice) {
    '1' {
        Get-NetFirewallRule -Group 'Torwacht' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Set-NetFirewallProfile -All -DefaultOutboundAction Allow -AllowInboundRules True
        & netsh.exe advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound | Out-Null
        Write-Host 'Torwacht-Regeln entfernt, ausgehender Verkehr erlaubt.'
    }
    '2' {
        $first = Get-ChildItem (Join-Path $data 'snapshots') -Filter '*.json' -ErrorAction SilentlyContinue |
            ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json } |
            Where-Object { $_.label -like 'Vor Torwacht*' } | Sort-Object time | Select-Object -First 1
        if ($first) {
            & netsh.exe advfirewall import (Join-Path $data "snapshots\$($first.id).wfw") | Out-Null
            Write-Host 'Zustand von vor der Installation wiederhergestellt.'
        } else {
            Write-Host 'Kein Schnappschuss „Vor Torwacht“ gefunden – Firewall bleibt unverändert.' -ForegroundColor Yellow
        }
    }
    default { Write-Host 'Firewall bleibt unverändert.' }
}

Start-Sleep -Milliseconds 500
Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
$keep = Read-Host "Einstellungen, Protokoll und Schnappschüsse in $data behalten? (j/n)"
if ($keep -eq 'n') { Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host 'Torwacht wurde entfernt.' -ForegroundColor Green
