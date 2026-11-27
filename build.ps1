# Baut Torwacht komplett und legt eine installierbare Kopie unter dist\Torwacht ab.
#   powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

Write-Host '1/3  Tests (Kern) …'
Push-Location $root
cargo test -p torwacht-core --quiet
$code = $LASTEXITCODE
Pop-Location
if ($code) { throw 'Tests fehlgeschlagen' }

Write-Host '2/3  Dienst und Oberfläche (Rust, Release) …'
Push-Location $root
# Rust bettet Quellpfade ein (z. B. für Fehlermeldungen) – Benutzerordner und Projektpfad durch neutrale Namen
# ersetzen, damit die EXE-Dateien keinen Benutzernamen verraten. Als „encoded“ übergeben, weil Pfade Leerzeichen
# enthalten können.
$env:CARGO_ENCODED_RUSTFLAGS = @("--remap-path-prefix=$env:USERPROFILE=~", "--remap-path-prefix=$root=torwacht") -join [char]0x1f
try {
    cargo build --release -p torwacht-dienst -p torwacht
    $code = $LASTEXITCODE
} finally {
    Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
    Pop-Location
}
if ($code) { throw 'Rust-Build fehlgeschlagen' }

Write-Host '3/3  dist\Torwacht zusammenstellen …'
$dist = "$root\dist\Torwacht"
New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item "$root\target\release\torwacht.exe" "$dist\Torwacht.exe" -Force
Copy-Item "$root\target\release\torwacht-dienst.exe" "$dist\torwacht-dienst.exe" -Force
Copy-Item "$root\scripts\install.ps1", "$root\scripts\deinstall.ps1", "$root\scripts\LIESMICH.txt" $dist -Force
Write-Host "Fertig: $dist"
Write-Host "Installieren (als Administrator):  powershell -ExecutionPolicy Bypass -File `"$dist\install.ps1`""
