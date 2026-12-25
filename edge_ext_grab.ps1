#requires -Version 5.1
# ============================================================
#  EDGE-EXT-GRAB v1 - Live extension collector (no close!)
#  Grabs extensions CODE + ALL their data, for any Chromium
#  browser, WHILE IT IS RUNNING (VSS attempt first, plain copy
#  fallback - never closes any browser).
#  Per profile it takes:
#    Extensions/<id>/                     (the code itself)
#    Local Extension Settings/<id>/       (leveldb settings+data)
#    Sync Extension Settings/<id>/
#    Extension State/<id>/                (app state)
#    IndexedDB/chrome-extension_<id>_*/   (big app databases)
#    Local Storage/leveldb  (when -AllExtensions / wildcards,
#      whole profile localStorage so nothing is missed)
#    Preferences + Secure Preferences     (registration + settings)
#  Out : <script folder>\EXTPACK_<PC>_<time>.7z  (AES, pass 009)
# ============================================================
param(
  [string]$Browser = 'Edge',          # Edge | Chrome | Brave | Chromium
  [string]$ExtId   = '*',             # '*' = ALL, or a specific ext id
  [string]$Pass    = '009'
)

$ErrorActionPreference = 'SilentlyContinue'
$Base  = $PSScriptRoot
$Work  = Join-Path $Base '_workext'
$Stage = Join-Path $Work ("S_" + [Guid]::NewGuid().ToString('N').Substring(0,8))
$OutZip = Join-Path $Base ("EXTPACK_{0}_{1}.7z" -f $env:COMPUTERNAME,(Get-Date -Format 'yyyyMMdd_HHmmss'))
$SevenZ = Join-Path $Base '7zr.exe'
if (-not (Test-Path $SevenZ)) { $SevenZ = 'C:\Program Files\7-Zip\7z.exe' }

Write-Host "=== EXT-GRAB ($Browser, ext=$ExtId) ==="
Write-Host "[*] Out will be: $OutZip"

# --- map browser friendly-name -> its User Data dir leaf ---
$bmap = @{ Edge='Microsoft\Edge\User Data'; Chrome='Google\Chrome\User Data';
           Brave='BraveSoftware\Brave-Browser\User Data'; Chromium='Chromium\User Data';
           Opera='Opera Software\Opera Stable' }
$bLeaf = $bmap[$Browser]; if (-not $bLeaf) { Write-Host "[!] Unknown browser '$Browser'. Use: $($bmap.Keys -join ', ')"; exit 1 }

# --- try a VSS snapshot once so locked leveldb files can be read live ---
$shadowDev = ''
try {
  $before = @(Get-CimInstance Win32_ShadowCopy | ForEach-Object { $_.ID })
  $r = ([wmiclass]'Win32_ShadowCopy').Create('C:\', 'ExtGrabLive')
  if ($r.ReturnValue -eq 0) {
    $new = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -notin $before } |
           Sort-Object InstallDate -Descending | Select-Object -First 1
    if ($new) { $script:MyShadow = $new; $shadowDev = "$($new.DeviceObject)\" }
  }
} catch {}
Write-Host "[i] VSS live snapshot: $(if($shadowDev){'ON'}else{'unavailable - copying live'})"

$copied = 0
foreach ($ud in (Get-ChildItem 'C:\Users' -Directory)) {
  if ($ud.Name -in @('Public','Default','Default User','All Users')) { continue }
  $rootAbs = Join-Path (Join-Path $ud.FullName 'AppData\Local') $bLeaf
  if (-not (Test-Path $rootAbs)) { continue }
  # shadow twin of the same absolute path
  $root = $rootAbs
  if ($shadowDev -and $root.StartsWith('C:\')) { $root = $shadowDev + $root.Substring(3) }

  foreach ($profDir in (Get-ChildItem $root -Directory | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
    $pName = $profDir.Name
    $destP = Join-Path "$Stage\$($ud.Name)" $pName
    foreach ($item in @('Preferences','Secure Preferences')) {
      $src = Join-Path $profDir.FullName $item
      if (Test-Path $src) { New-Item -ItemType Directory -Path $destP -Force | Out-Null
        Copy-Item $src (Join-Path $destP $item) -Force; $copied++ }
    }
    foreach ($sub in @('Extensions','Local Extension Settings','Sync Extension Settings','Extension State')) {
      $base2 = Join-Path $profDir.FullName $sub
      if (-not (Test-Path $base2)) { continue }
      $kids = @(Get-ChildItem $base2 -Directory)
      if ($ExtId -ne '*') { $kids = @($kids | Where-Object { $_.Name -like "*$ExtId*" }) }
      foreach ($k in $kids) {
        $d = Join-Path $destP "$sub"; New-Item -ItemType Directory -Path $d -Force | Out-Null
        & robocopy "$($k.FullName)" "$d\$($k.Name)" /E /R:0 /W:0 /NFL /NDL /NJH /NJS /NP | Out-Null
        $copied++
      }
    }
    $idb = Join-Path $profDir.FullName 'IndexedDB'
    if (Test-Path $idb) {
      $kids = @(Get-ChildItem $idb -Directory)
      if ($ExtId -ne '*') { $kids = @($kids | Where-Object { $_.Name -like "*$ExtId*" }) }
      foreach ($k in $kids) {
        $d = Join-Path $destP 'IndexedDB'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        & robocopy "$($k.FullName)" "$d\$($k.Name)" /E /R:0 /W:0 /NFL /NDL /NJH /NJS /NP | Out-Null
        $copied++
      }
    }
    if ($ExtId -eq '*') {  # keep whole-profile localStorage so every ext is covered
      $ls = Join-Path $profDir.FullName 'Local Storage'
      if (Test-Path $ls) {
        $d = Join-Path $destP 'Local Storage'; New-Item -ItemType Directory -Path $d -Force | Out-Null
        & robocopy "$ls" "$d" /E /R:0 /W:0 /NFL /NDL /NJH /NJS /NP | Out-Null
        $copied++
      }
    }
  }
}

if ($script:MyShadow) { $script:MyShadow.Delete() | Out-Null; Write-Host '[i] VSS snapshot removed' }

if ($copied -eq 0) { Write-Host '[!] Nothing matched - check -Browser / -ExtId'; exit 1 }
Write-Host "[+] Items copied: $copied"

# --- pack AES with password (relative-path trick) ---
New-Item -ItemType Directory -Path $Stage -Force | Out-Null
Push-Location $Stage
& $SevenZ a -t7z -mx=3 -mhe=on -p"$Pass" ('..\' + '..\' + [IO.Path]::GetFileName($OutZip)) '*' | Out-Null
Pop-Location
Remove-Item $Work -Recurse -Force

if (-not (Test-Path $OutZip)) { Write-Host '[!] pack failed'; exit 2 }
$mb = [math]::Round((Get-Item $OutZip).Length/1MB,1)
Write-Host "[+] DONE: $OutZip  ($mb MB)   pass='$Pass'"
