param(
    [switch]$Release,
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch = 'amd64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'version.ps1')
$releaseVersion = Get-RosetunVersion
$version = $releaseVersion.Version
$fileVersion = $releaseVersion.FileVersion
# With -Release (the release workflow) cargo-about is installed here, never restored from a cache.
$cargoAboutVersion = '0.9.2'
$installedCargoAbout = & cargo about --version 2>$null
if ($LASTEXITCODE -ne 0 -or ($installedCargoAbout | Out-String).Trim() -ne "cargo-about $cargoAboutVersion") {
    if (-not $Release) {
        throw "cargo-about $cargoAboutVersion is required. Install it with: cargo install cargo-about --locked --version $cargoAboutVersion --features cli --force"
    }
    & cargo install cargo-about --locked --version $cargoAboutVersion --features cli --force
    if ($LASTEXITCODE -ne 0) {
        throw "Installing cargo-about $cargoAboutVersion failed with cargo exit code $LASTEXITCODE."
    }
    $installedCargoAbout = & cargo about --version 2>$null
    if ($LASTEXITCODE -ne 0 -or ($installedCargoAbout | Out-String).Trim() -ne "cargo-about $cargoAboutVersion") {
        throw "cargo-about $cargoAboutVersion is unavailable after installation."
    }
}

# Update these together with Install-RosetunSingBox, SUPPORTED_SING_BOX_VERSION and installer/linux/build-deb.sh.
$singBoxVersion = '1.14.3'
$xrayVersion = '26.11.9'
# GitHub's archives of the v<version> tags, shipped with -Release as the corresponding source.
$singBoxSourceHash = '9A8E3712A5F611AD95F1D16874BBDCDFFBD3B8EED16DAE2D71CE7042A33C3386'
$xraySourceHash = 'D5A47BED1B85E1CDFE3CB2F88A02E2DB7144F0F8BEE541D20B84FAFA8FDF6C8D'
$wintunVersion = '0.14.1'
if ($Arch -eq 'arm64') {
    $rustTarget = 'aarch64-pc-windows-msvc'
    $singBoxArchiveName = "sing-box-$singBoxVersion-windows-arm64"
    $expectedHash = 'DB11AFC05195E2E6484830A0A62050A22B3D488E080BFA8E21023E55CA3153D4'
    $xrayArchiveName = 'Xray-windows-arm64-v8a.zip'
    $xrayArchiveHash = '9FDD48FF890E54FFDC37F92DF9037C940FE4D4F914755B70CC644B97E9678A83'
    $wintunDllLength = 222488
    $wintunDllHash = 'F7BA89005544BE9D85231A9E0D5F23B2D15B3311667E2DAD0DEBD344918A3F80'
    $setupFileName = "rosetun-$version-windows-arm64-setup.exe"
}
else {
    $rustTarget = ''
    $singBoxArchiveName = "sing-box-$singBoxVersion-windows-amd64"
    $expectedHash = '5C19BB3F8C12D4E85B3D47FE63123A7624B314B58DD7A8E32F51004F1C4D2FAF'
    $xrayArchiveName = 'Xray-windows-64.zip'
    $xrayArchiveHash = '1262522266337B824F07BEB8E1375786B437683B3890105469088F8E17E0A69D'
    $wintunDllLength = 427552
    $wintunDllHash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
    $setupFileName = "rosetun-$version-setup.exe"
}
$versionFile = Get-Content -LiteralPath (Join-Path $root 'crates/rosetun-engines/src/singbox/version.rs') -Raw
$supportedVersion = [regex]::Match($versionFile, '(?m)^pub const SUPPORTED_SING_BOX_VERSION:\s*&str\s*=\s*"([^"]+)"\s*;')
if (-not $supportedVersion.Success) {
    throw 'Cannot read SUPPORTED_SING_BOX_VERSION from version.rs.'
}
if ($singBoxVersion -ne $supportedVersion.Groups[1].Value) {
    throw "Installer sing-box $singBoxVersion differs from SUPPORTED_SING_BOX_VERSION $($supportedVersion.Groups[1].Value)."
}
$xrayVersionFile = Get-Content -LiteralPath (Join-Path $root 'crates/rosetun-engines/src/xray/version.rs') -Raw
$supportedXrayVersion = [regex]::Match($xrayVersionFile, '(?m)^pub const SUPPORTED_XRAY_VERSION:\s*&str\s*=\s*"([^"]+)"\s*;')
if (-not $supportedXrayVersion.Success -or $xrayVersion -ne $supportedXrayVersion.Groups[1].Value) {
    throw "Installer Xray $xrayVersion differs from SUPPORTED_XRAY_VERSION in version.rs."
}

$buildDir = if ($rustTarget) { Join-Path $root "target/$rustTarget/release" } else { Join-Path $root 'target/release' }
$outputDir = Join-Path $root 'target/installer'
$licensesDir = Join-Path $outputDir 'licenses'
$singBoxDir = Join-Path $outputDir "sing-box-$Arch"
$binary = Join-Path $singBoxDir 'sing-box.exe'
$license = Join-Path $singBoxDir 'LICENSE'
$xrayDir = Join-Path $outputDir "xray-$Arch"
$xrayBinary = Join-Path $xrayDir 'xray.exe'

if (Test-Path -LiteralPath $licensesDir) {
    Remove-Item -LiteralPath $licensesDir -Recurse -Force
}
New-Item -ItemType Directory -Path $licensesDir -Force | Out-Null

Push-Location $root
try {
    $targetArgs = if ($rustTarget) { @('--target', $rustTarget) } else { @() }
    # The CLI in a run of its own: one run would give it the GUI's features.
    & cargo build -q --release --locked @targetArgs -p rosetun-gui -p rosetun-helper-privileged
    if ($LASTEXITCODE -ne 0) {
        throw "Building release binaries failed with cargo exit code $LASTEXITCODE."
    }
    & cargo build -q --release --locked @targetArgs -p rosetun-cli
    if ($LASTEXITCODE -ne 0) {
        throw "Building release binaries failed with cargo exit code $LASTEXITCODE."
    }
    & cargo -q about generate --fail --locked installer/third-party.hbs -o (Join-Path $licensesDir 'third-party.html')
    if ($LASTEXITCODE -ne 0) {
        throw "Generating Rust crate licenses failed with cargo-about exit code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}

if (-not ((Test-Path -LiteralPath $binary -PathType Leaf) -and
           (Test-Path -LiteralPath $license -PathType Leaf) -and
           (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -eq $expectedHash)) {
    $name = $singBoxArchiveName
    $url = "https://github.com/SagerNet/sing-box/releases/download/v$singBoxVersion/$name.zip"
    $tempDir = Join-Path ([IO.Path]::GetTempPath()) ("rosetun-installer-" + [guid]::NewGuid().ToString('N'))
    $archive = Join-Path $tempDir "$name.zip"
    $unpacked = Join-Path $tempDir 'unpacked'
    New-Item -ItemType Directory -Path $tempDir | Out-Null
    try {
        # The pinned hash below vouches for the file, so a revocation server that
        # cannot be reached (CRYPT_E_REVOCATION_OFFLINE) must not stop the build;
        # a certificate known to be revoked still does.
        & curl.exe --fail --silent --show-error --location --ssl-revoke-best-effort --output $archive $url
        if ($LASTEXITCODE -ne 0) {
            throw "Downloading $url failed with curl exit code $LASTEXITCODE."
        }
        Expand-Archive -LiteralPath $archive -DestinationPath $unpacked
        $downloadedBinary = Join-Path $unpacked "$name/sing-box.exe"
        $downloadedLicense = Join-Path $unpacked "$name/LICENSE"
        if (-not (Test-Path -LiteralPath $downloadedLicense -PathType Leaf)) {
            throw "Archive $url does not contain LICENSE."
        }
        $hash = (Get-FileHash -LiteralPath $downloadedBinary -Algorithm SHA256).Hash
        if ($hash -ne $expectedHash) {
            throw "sing-box.exe from $url has SHA-256 $hash, expected $expectedHash."
        }
        New-Item -ItemType Directory -Path $singBoxDir -Force | Out-Null
        Copy-Item -LiteralPath $downloadedBinary -Destination $binary -Force
        Copy-Item -LiteralPath $downloadedLicense -Destination $license -Force
    }
    finally {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$xrayUrl = "https://github.com/XTLS/Xray-core/releases/download/v$xrayVersion/$xrayArchiveName"
$xrayTemp = Join-Path ([IO.Path]::GetTempPath()) ("rosetun-xray-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $xrayTemp | Out-Null
try {
    $archive = Join-Path $xrayTemp $xrayArchiveName
    # As for sing-box: the pinned hash vouches for the archive.
    & curl.exe --fail --silent --show-error --location --ssl-revoke-best-effort --output $archive $xrayUrl
    if ($LASTEXITCODE -ne 0) {
        throw "Downloading $xrayUrl failed with curl exit code $LASTEXITCODE."
    }
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    if ($hash -ne $xrayArchiveHash) {
        throw "Xray archive from $xrayUrl has SHA-256 $hash, expected $xrayArchiveHash."
    }
    Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $xrayTemp 'unpacked')
    $downloadedXray = Join-Path $xrayTemp 'unpacked/xray.exe'
    if (-not (Test-Path -LiteralPath $downloadedXray -PathType Leaf)) {
        throw "Xray archive $xrayUrl does not contain xray.exe."
    }
    New-Item -ItemType Directory -Path $xrayDir -Force | Out-Null
    Copy-Item -LiteralPath $downloadedXray -Destination $xrayBinary -Force
}
finally {
    Remove-Item -LiteralPath $xrayTemp -Recurse -Force -ErrorAction SilentlyContinue
}

# Extract the pinned DLL from the unmodified official executable.
$singBoxBytes = [IO.File]::ReadAllBytes($binary)
$wintunFound = $false
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $offset = [Array]::IndexOf($singBoxBytes, [byte]0x4D, 0)
    while ($offset -ge 0 -and $offset -le $singBoxBytes.Length - $wintunDllLength) {
        if ($singBoxBytes[$offset + 1] -eq 0x5A) {
            $candidateHash = [BitConverter]::ToString($sha256.ComputeHash($singBoxBytes, $offset, $wintunDllLength)).Replace('-', '')
            if ($candidateHash -eq $wintunDllHash) {
                $wintunBytes = [byte[]]::new($wintunDllLength)
                [Array]::Copy($singBoxBytes, $offset, $wintunBytes, 0, $wintunDllLength)
                [IO.File]::WriteAllBytes((Join-Path $singBoxDir 'wintun.dll'), $wintunBytes)
                $wintunFound = $true
                break
            }
        }
        $offset = [Array]::IndexOf($singBoxBytes, [byte]0x4D, $offset + 1)
    }
}
finally {
    $sha256.Dispose()
}
if (-not $wintunFound) {
    throw "Wintun notice verification failed: sing-box.exe does not contain the pinned Wintun $wintunVersion $Arch DLL (SHA-256 $wintunDllHash). Review the Wintun version, DLL pin and license notices before packaging."
}

Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination (Join-Path $licensesDir 'rosetun.txt')
Copy-Item -LiteralPath $license -Destination (Join-Path $licensesDir 'sing-box.txt')
Copy-Item -LiteralPath (Join-Path $root 'installer/third-party/xray-mpl-2.0.txt') -Destination $licensesDir
$xrayNotice = @"
Rosetun ships the unmodified official Xray-core $xrayVersion executable,
$xrayArchiveName SHA-256 $xrayArchiveHash, under the Mozilla Public License 2.0
(see xray-mpl-2.0.txt). No Xray geoip.dat or geosite.dat files are installed.

Corresponding source:
https://github.com/XTLS/Xray-core/tree/v$xrayVersion
https://github.com/XTLS/Xray-core/archive/refs/tags/v$xrayVersion.tar.gz

Every Rosetun release on GitHub also carries a copy of that source archive.
"@
Set-Content -LiteralPath (Join-Path $licensesDir 'xray-source.txt') -Value $xrayNotice -Encoding utf8
Copy-Item -LiteralPath (Join-Path $root 'installer/third-party/wintun-prebuilt-binaries-license.txt') -Destination $licensesDir
$wintunNotice = @"
The unmodified official sing-box $singBoxVersion executable embeds Wintun $wintunVersion.
Rosetun's native TUN loads a standalone copy of the same pinned DLL.
The prebuilt Wintun DLL is copyrighted by WireGuard LLC and is distributed
under the Wintun Prebuilt Binaries License; see wintun-prebuilt-binaries-license.txt.

Upstream binary distribution:
https://www.wintun.net/builds/wintun-$wintunVersion.zip
Embedded $Arch DLL: $wintunDllLength bytes, SHA-256 $wintunDllHash.

Wintun source code (GPL-2.0):
https://git.zx2c4.com/wintun/tree/?h=$wintunVersion

Rosetun is not affiliated with WireGuard LLC.

License source:
https://git.zx2c4.com/wintun/plain/prebuilt-binaries-license.txt?h=$wintunVersion
"@
Set-Content -LiteralPath (Join-Path $licensesDir 'wintun.txt') -Value $wintunNotice -Encoding utf8
Copy-Item -Path (Join-Path $root 'crates/rosetun-gui/assets/fonts/OFL-*.txt') -Destination $licensesDir
Copy-Item -LiteralPath (Join-Path $root 'crates/rosetun-gui/assets/flags/MIT-flag-icons.txt') -Destination $licensesDir
$sourceNotice = @"
sing-box $singBoxVersion is licensed under the GNU General Public License,
version 3 or later (see sing-box.txt). Rosetun ships the unmodified official
build $singBoxArchiveName, sing-box.exe SHA-256 $expectedHash.

Corresponding source:
https://github.com/SagerNet/sing-box/tree/v$singBoxVersion
https://github.com/SagerNet/sing-box/archive/refs/tags/v$singBoxVersion.tar.gz

Every Rosetun release on GitHub also carries a copy of that source archive.
"@
Set-Content -LiteralPath (Join-Path $licensesDir 'sing-box-source.txt') -Value $sourceNotice -Encoding utf8

if ($env:ISCC) {
    $iscc = $env:ISCC
}
else {
    $iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}
if (-not $iscc -or -not (Test-Path -LiteralPath $iscc -PathType Leaf)) {
    throw 'Inno Setup 6.3 or later is required: https://jrsoftware.org/isdl.php (or set ISCC)'
}

New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
$issPath = Join-Path $PSScriptRoot 'rosetun.iss'
# Inno Setup reads a script without a BOM as ANSI, which turns the Russian messages
# into mojibake without any error. The source stays BOM-free for editors, so ISCC gets
# a copy with a BOM. It sits next to the source, so every relative path in the script
# resolves as before, and is Git-ignored.
$compiledIssPath = Join-Path $PSScriptRoot 'rosetun.build.iss'
$issBytes = [IO.File]::ReadAllBytes($issPath)
$bomLength = if ($issBytes.Length -ge 3 -and $issBytes[0] -eq 0xEF -and $issBytes[1] -eq 0xBB -and $issBytes[2] -eq 0xBF) { 3 } else { 0 }
# Strict decoding rejects a script that is not UTF-8; the BOM is cut off first so it is not doubled.
$issText = [Text.UTF8Encoding]::new($false, $true).GetString($issBytes, $bomLength, $issBytes.Length - $bomLength)
try {
    # WriteAllText replaces a copy left behind by an interrupted build.
    [IO.File]::WriteAllText($compiledIssPath, $issText, [Text.UTF8Encoding]::new($true))
    $compiledBytes = [IO.File]::ReadAllBytes($compiledIssPath)
    $compiledHasBom = $compiledBytes.Length -ge 3 -and $compiledBytes[0] -eq 0xEF -and $compiledBytes[1] -eq 0xBB -and $compiledBytes[2] -eq 0xBF
    $nonAscii = $compiledBytes | Where-Object { $_ -gt 0x7F } | Select-Object -First 1
    if ($null -ne $nonAscii -and -not $compiledHasBom) {
        throw "$compiledIssPath has non-ASCII text but no UTF-8 BOM, so Inno Setup would read it as ANSI and corrupt the Russian messages."
    }
    & $iscc /Qp "/DArch=$Arch" "/DAppVersion=$version" "/DFileVersion=$fileVersion" "/DBuildDir=$buildDir" "/DSingBoxDir=$singBoxDir" "/DXrayDir=$xrayDir" "/DLicensesDir=$licensesDir" "/O$outputDir" $compiledIssPath
    if ($LASTEXITCODE -ne 0) {
        throw "Compiling $issPath failed with ISCC exit code $LASTEXITCODE."
    }
}
finally {
    Remove-Item -LiteralPath $compiledIssPath -Force -ErrorAction SilentlyContinue
}
$setup = Join-Path $outputDir $setupFileName
if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) {
    throw "ISCC did not produce $setup."
}
Write-Host "Installer: $setup"
Write-Host "SHA-256: $((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash)"

if ($Release -and $Arch -eq 'amd64') {
    $sourceArchive = Join-Path $outputDir "sing-box-$singBoxVersion-source.tar.gz"
    $partialArchive = "$sourceArchive.download"
    $sourceUrl = "https://github.com/SagerNet/sing-box/archive/refs/tags/v$singBoxVersion.tar.gz"
    try {
        & curl.exe --fail --location --silent --show-error --output $partialArchive $sourceUrl
        if ($LASTEXITCODE -ne 0) {
            throw "Downloading $sourceUrl failed with curl exit code $LASTEXITCODE."
        }
        $hash = (Get-FileHash -LiteralPath $partialArchive -Algorithm SHA256).Hash
        if ($hash -ne $singBoxSourceHash) {
            throw "sing-box source archive from $sourceUrl has SHA-256 $hash, expected $singBoxSourceHash. Check that tag v$singBoxVersion still points to the commit the release binary was built from before updating the pinned hash."
        }
        Move-Item -LiteralPath $partialArchive -Destination $sourceArchive -Force
    }
    finally {
        if (Test-Path -LiteralPath $partialArchive) {
            Remove-Item -LiteralPath $partialArchive -Force
        }
    }

    $xraySourceArchive = Join-Path $outputDir "xray-$xrayVersion-source.tar.gz"
    $xrayPartial = "$xraySourceArchive.download"
    $xraySourceUrl = "https://github.com/XTLS/Xray-core/archive/refs/tags/v$xrayVersion.tar.gz"
    try {
        & curl.exe --fail --location --silent --show-error --output $xrayPartial $xraySourceUrl
        if ($LASTEXITCODE -ne 0) {
            throw "Downloading $xraySourceUrl failed with curl exit code $LASTEXITCODE."
        }
        $hash = (Get-FileHash -LiteralPath $xrayPartial -Algorithm SHA256).Hash
        if ($hash -ne $xraySourceHash) {
            throw "Xray source archive from $xraySourceUrl has SHA-256 $hash, expected $xraySourceHash. Check that tag v$xrayVersion still points to the commit the release binary was built from before updating the pinned hash."
        }
        Move-Item -LiteralPath $xrayPartial -Destination $xraySourceArchive -Force
    }
    finally {
        if (Test-Path -LiteralPath $xrayPartial) {
            Remove-Item -LiteralPath $xrayPartial -Force
        }
    }

    $setupHash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    $sourceFileHash = (Get-FileHash -LiteralPath $sourceArchive -Algorithm SHA256).Hash.ToLowerInvariant()
    $xraySourceFileHash = (Get-FileHash -LiteralPath $xraySourceArchive -Algorithm SHA256).Hash.ToLowerInvariant()
    $checksums = @(
        "$setupHash  $([IO.Path]::GetFileName($setup))"
        "$sourceFileHash  $([IO.Path]::GetFileName($sourceArchive))"
        "$xraySourceFileHash  $([IO.Path]::GetFileName($xraySourceArchive))"
    )
    $utf8 = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText((Join-Path $outputDir 'SHA256SUMS.txt'), ($checksums -join "`n") + "`n", $utf8)

    $notes = [IO.File]::ReadAllText((Join-Path $root 'installer/release-notes.md'), [Text.Encoding]::UTF8)
    $notes = $notes.Replace('{{version}}', $version)
    $notes = $notes.Replace('{{setup}}', [IO.Path]::GetFileName($setup))
    $notes = $notes.Replace('{{sha256}}', $setupHash)
    $notes = $notes.Replace('{{sing_box_version}}', $singBoxVersion)
    $notes = $notes.Replace('{{xray_version}}', $xrayVersion)
    $notes = $notes.Replace('{{wintun_version}}', $wintunVersion)
    [IO.File]::WriteAllText((Join-Path $outputDir 'release-notes.md'), $notes, $utf8)

    if ($env:GITHUB_OUTPUT) {
        $outputs = "version=$version`nprerelease=$($releaseVersion.Prerelease.ToString().ToLowerInvariant())`nsetup=$setup`n"
        [IO.File]::AppendAllText($env:GITHUB_OUTPUT, $outputs, $utf8)
    }
    Write-Host "Source archive: $sourceArchive"
    Write-Host "Xray source archive: $xraySourceArchive"
}
