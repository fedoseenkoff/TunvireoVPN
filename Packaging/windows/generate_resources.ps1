#Requires -Version 5.1
param(
    [switch]$Force,
    [string]$Version = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$repoRoot = Resolve-Path (Join-Path $scriptDir "..\..")
if (-not $Version) {
    $verFile = Join-Path $repoRoot "VERSION"
    $baseVer = if (Test-Path $verFile) { (Get-Content -Raw $verFile).Trim() } else { "1.0.0" }
    $Version = "$baseVer.0"
}
$vParts = $Version.Split('.')
while ($vParts.Count -lt 4) { $vParts += "0" }
$verDot = "$($vParts[0]).$($vParts[1]).$($vParts[2]).$($vParts[3])"
$verComma = "$($vParts[0]),$($vParts[1]),$($vParts[2]),$($vParts[3])"
$srcPng = Join-Path $repoRoot "Packaging\linux\com.fedoseenkoff.TunvireoVPN.png"
$resDir = Join-Path $scriptDir "resources"
$resOut = Join-Path $resDir "TunvireoVPN.res"
$helperResOut = Join-Path $resDir "TunvireoVPNHelper.res"
$icoOut = Join-Path $resDir "TunvireoVPN.ico"
$bannerBmpOut = Join-Path $resDir "WixBanner.bmp"
$dialogBmpOut = Join-Path $resDir "WixDialog.bmp"

if (-not (Test-Path $srcPng)) {
    throw "Source artwork not found: $srcPng"
}

New-Item -ItemType Directory -Force -Path $resDir | Out-Null

# Locate rc.exe from Windows SDK
$rcCmd = Get-Command rc.exe -ErrorAction SilentlyContinue
$rcExe = if ($rcCmd) { $rcCmd.Source } else { $null }
if (-not $rcExe) {
    $kitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $rcExe = Get-ChildItem $kitsRoot -Directory |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "x64\rc.exe" } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
    }
}
if (-not $rcExe -or -not (Test-Path $rcExe)) {
    throw "Windows SDK rc.exe not found."
}

Add-Type -AssemblyName System.Drawing

function New-ResizedBitmap {
    param(
        [System.Drawing.Image]$Source,
        [int]$Size,
        [string]$Mode = "normal"
    )
    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $g.Clear([System.Drawing.Color]::Transparent)

        $attrs = New-Object System.Drawing.Imaging.ImageAttributes
        if ($Mode -eq "disconnected") {
            # Desaturated neutral tone for disconnected tray state
            $cm = New-Object System.Drawing.Imaging.ColorMatrix
            $cm.Matrix00 = 0.28; $cm.Matrix01 = 0.28; $cm.Matrix02 = 0.28
            $cm.Matrix10 = 0.45; $cm.Matrix11 = 0.45; $cm.Matrix12 = 0.45
            $cm.Matrix20 = 0.14; $cm.Matrix21 = 0.14; $cm.Matrix22 = 0.14
            $cm.Matrix33 = 0.90; $cm.Matrix44 = 1.0
            $attrs.SetColorMatrix($cm)
        }

        $dest = New-Object System.Drawing.Rectangle(0, 0, $Size, $Size)
        $g.DrawImage($Source, $dest, 0, 0, $Source.Width, $Source.Height, [System.Drawing.GraphicsUnit]::Pixel, $attrs)
        $attrs.Dispose()

        if ($Mode -ne "normal" -and $Mode -ne "disconnected") {
            $badgeColor = switch ($Mode) {
                "connecting" { [System.Drawing.Color]::FromArgb(255, 0, 103, 184) }
                "connected"  { [System.Drawing.Color]::FromArgb(255, 16, 124, 65) }
                "warning"    { [System.Drawing.Color]::FromArgb(255, 216, 98, 0) }
                "error"      { [System.Drawing.Color]::FromArgb(255, 196, 43, 28) }
                default      { [System.Drawing.Color]::FromArgb(255, 110, 118, 129) }
            }
            $d = [Math]::Max(7, [int][Math]::Round($Size * 0.44))
            $x = $Size - $d
            $y = $Size - $d
            $ringBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
            $fillBrush = New-Object System.Drawing.SolidBrush($badgeColor)
            $g.FillEllipse($ringBrush, $x - 1, $y - 1, $d + 1, $d + 1)
            $g.FillEllipse($fillBrush, $x, $y, $d - 1, $d - 1)

            if ($Mode -eq "connected") {
                $penW = [Math]::Max(1.3, $d * 0.16)
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, [float]$penW)
                $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
                [System.Drawing.PointF[]]$pts = @(
                    (New-Object System.Drawing.PointF([float]($x + $d * 0.24), [float]($y + $d * 0.50))),
                    (New-Object System.Drawing.PointF([float]($x + $d * 0.43), [float]($y + $d * 0.69))),
                    (New-Object System.Drawing.PointF([float]($x + $d * 0.74), [float]($y + $d * 0.30)))
                )
                $g.DrawLines($pen, $pts)
                $pen.Dispose()
            } elseif ($Mode -eq "error") {
                $penW = [Math]::Max(1.2, $d * 0.16)
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, [float]$penW)
                $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
                $g.DrawLine($pen, [float]($x + $d * 0.30), [float]($y + $d * 0.30), [float]($x + $d * 0.68), [float]($y + $d * 0.68))
                $g.DrawLine($pen, [float]($x + $d * 0.68), [float]($y + $d * 0.30), [float]($x + $d * 0.30), [float]($y + $d * 0.68))
                $pen.Dispose()
            } elseif ($Mode -eq "warning") {
                $penW = [Math]::Max(1.2, $d * 0.17)
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, [float]$penW)
                $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
                $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
                $g.DrawLine($pen, [float]($x + $d * 0.48), [float]($y + $d * 0.25), [float]($x + $d * 0.48), [float]($y + $d * 0.54))
                $g.DrawLine($pen, [float]($x + $d * 0.48), [float]($y + $d * 0.71), [float]($x + $d * 0.48), [float]($y + $d * 0.74))
                $pen.Dispose()
            } elseif ($Mode -eq "connecting") {
                $dotBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
                $r = [float]($d * 0.18)
                $g.FillEllipse($dotBrush, [float]($x + $d * 0.48 - $r), [float]($y + $d * 0.48 - $r), $r * 2, $r * 2)
                $dotBrush.Dispose()
            }

            $fillBrush.Dispose()
            $ringBrush.Dispose()
        }
    } finally {
        $g.Dispose()
    }
    return $bmp
}

function Write-MultiSizeIco {
    param(
        [System.Drawing.Image]$Source,
        [int[]]$Sizes,
        [string]$OutputPath,
        [string]$Mode = "normal"
    )
    $pngBlobs = New-Object System.Collections.Generic.List[byte[]]
    foreach ($sz in $Sizes) {
        $bmp = New-ResizedBitmap -Source $Source -Size $sz -Mode $Mode
        $ms = New-Object System.IO.MemoryStream
        try {
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            $pngBlobs.Add($ms.ToArray())
        } finally {
            $ms.Dispose()
            $bmp.Dispose()
        }
    }

    $fs = [System.IO.File]::Create($OutputPath)
    $bw = New-Object System.IO.BinaryWriter($fs)
    try {
        # ICONDIR header
        $bw.Write([uint16]0)             # reserved
        $bw.Write([uint16]1)             # type = ICON
        $bw.Write([uint16]$Sizes.Length) # count

        $offset = 6 + (16 * $Sizes.Length)
        for ($i = 0; $i -lt $Sizes.Length; $i++) {
            $sz = $Sizes[$i]
            $blob = $pngBlobs[$i]
            $dimByte = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
            $bw.Write($dimByte)            # width
            $bw.Write($dimByte)            # height
            $bw.Write([byte]0)             # color count
            $bw.Write([byte]0)             # reserved
            $bw.Write([uint16]1)           # planes
            $bw.Write([uint16]32)          # bit count
            $bw.Write([uint32]$blob.Length)
            $bw.Write([uint32]$offset)
            $offset += $blob.Length
        }
        foreach ($blob in $pngBlobs) {
            $bw.Write($blob)
        }
    } finally {
        $bw.Dispose()
        $fs.Dispose()
    }
}

$img = [System.Drawing.Image]::FromFile($srcPng)
try {
    $appSizes = @(16, 20, 24, 32, 48, 64, 128, 256)
    Write-MultiSizeIco -Source $img -Sizes $appSizes -OutputPath $icoOut -Mode "normal"

    $traySizes = @(16, 20, 24, 32)
    Write-MultiSizeIco -Source $img -Sizes $traySizes -OutputPath (Join-Path $resDir "tray_disconnected.ico") -Mode "disconnected"
    Write-MultiSizeIco -Source $img -Sizes $traySizes -OutputPath (Join-Path $resDir "tray_connecting.ico")   -Mode "connecting"
    Write-MultiSizeIco -Source $img -Sizes $traySizes -OutputPath (Join-Path $resDir "tray_connected.ico")    -Mode "connected"
    Write-MultiSizeIco -Source $img -Sizes $traySizes -OutputPath (Join-Path $resDir "tray_warning.ico")      -Mode "warning"
    Write-MultiSizeIco -Source $img -Sizes $traySizes -OutputPath (Join-Path $resDir "tray_error.ico")        -Mode "error"

    # Generate WiX UI 24-bit BMP banner (493x58) and welcome/finish dialog backdrop (493x312)
    $bannerBmp = New-Object System.Drawing.Bitmap(493, 58, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $bg = [System.Drawing.Graphics]::FromImage($bannerBmp)
    try {
        $bg.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $bg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $bg.Clear([System.Drawing.Color]::White)
        $linePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 214, 221, 228), 1)
        $bg.DrawLine($linePen, 0, 57, 493, 57)
        $linePen.Dispose()
        $bg.DrawImage($img, (New-Object System.Drawing.Rectangle(441, 9, 40, 40)))
    } finally {
        $bg.Dispose()
    }
    $bannerBmp.Save($bannerBmpOut, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $bannerBmp.Dispose()

    $dialogBmp = New-Object System.Drawing.Bitmap(493, 312, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $dg = [System.Drawing.Graphics]::FromImage($dialogBmp)
    try {
        $dg.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $dg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $dg.Clear([System.Drawing.Color]::White)
        $leftRect = New-Object System.Drawing.Rectangle(0, 0, 164, 312)
        $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            $leftRect,
            [System.Drawing.Color]::FromArgb(255, 15, 42, 54),
            [System.Drawing.Color]::FromArgb(255, 24, 76, 94),
            [System.Drawing.Drawing2D.LinearGradientMode]::Vertical
        )
        $dg.FillRectangle($grad, $leftRect)
        $grad.Dispose()
        $dividerPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 214, 221, 228), 1)
        $dg.DrawLine($dividerPen, 164, 0, 164, 312)
        $dividerPen.Dispose()
        $dg.DrawImage($img, (New-Object System.Drawing.Rectangle(34, 42, 96, 96)))
    } finally {
        $dg.Dispose()
    }
    $dialogBmp.Save($dialogBmpOut, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $dialogBmp.Dispose()
} finally {
    $img.Dispose()
}

$manifestPath = Join-Path $resDir "TunvireoVPN.manifest"
$manifestContent = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="$verDot" processorArchitecture="amd64" name="TunvireoVPN.Windows" type="win32"/>
  <description>Tunvireo VPN — Secure Access. Flexible Routing.</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
"@
[System.IO.File]::WriteAllText($manifestPath, $manifestContent, (New-Object System.Text.UTF8Encoding($false)))

$rcPath = Join-Path $resDir "TunvireoVPN.rc"
$rcContent = @"
#pragma code_page(65001)

1   24   "TunvireoVPN.manifest"
101 ICON "TunvireoVPN.ico"
102 ICON "tray_disconnected.ico"
103 ICON "tray_connecting.ico"
104 ICON "tray_connected.ico"
105 ICON "tray_warning.ico"
106 ICON "tray_error.ico"

1 VERSIONINFO
FILEVERSION     $verComma
PRODUCTVERSION  $verComma
FILEFLAGSMASK   0x3fL
FILEFLAGS       0x0L
FILEOS          0x40004L
FILETYPE        0x1L
FILESUBTYPE     0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName",      "fedoseenkoff"
            VALUE "FileDescription",  "Tunvireo VPN — Secure Access. Flexible Routing."
            VALUE "FileVersion",      "$verDot"
            VALUE "InternalName",     "TunvireoVPNWindows"
            VALUE "LegalCopyright",   "© 2026–2027 fedoseenkoff"
            VALUE "OriginalFilename", "TunvireoVPNWindows.exe"
            VALUE "ProductName",      "Tunvireo VPN"
            VALUE "ProductVersion",   "$verDot"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"@
[System.IO.File]::WriteAllText($rcPath, $rcContent, (New-Object System.Text.UTF8Encoding($false)))

$helperRcPath = Join-Path $resDir "TunvireoVPNHelper.rc"
$helperRcContent = @"
#pragma code_page(65001)

101 ICON "TunvireoVPN.ico"

1 VERSIONINFO
FILEVERSION     $verComma
PRODUCTVERSION  $verComma
FILEFLAGSMASK   0x3fL
FILEFLAGS       0x0L
FILEOS          0x40004L
FILETYPE        0x1L
FILESUBTYPE     0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName",      "fedoseenkoff"
            VALUE "FileDescription",  "Tunvireo VPN Helper Service"
            VALUE "FileVersion",      "$verDot"
            VALUE "InternalName",     "TunvireoVPNWindowsHelper"
            VALUE "LegalCopyright",   "© 2026–2027 fedoseenkoff"
            VALUE "OriginalFilename", "TunvireoVPNWindowsHelper.exe"
            VALUE "ProductName",      "Tunvireo VPN"
            VALUE "ProductVersion",   "$verDot"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"@
[System.IO.File]::WriteAllText($helperRcPath, $helperRcContent, (New-Object System.Text.UTF8Encoding($false)))

Push-Location $resDir
try {
    & $rcExe /nologo /c65001 /fo $resOut $rcPath
    if ($LASTEXITCODE -ne 0) {
        throw "rc.exe failed for TunvireoVPN.rc with exit code $LASTEXITCODE"
    }
    & $rcExe /nologo /c65001 /fo $helperResOut $helperRcPath
    if ($LASTEXITCODE -ne 0) {
        throw "rc.exe failed for TunvireoVPNHelper.rc with exit code $LASTEXITCODE"
    }
    [System.IO.File]::WriteAllText((Join-Path $resDir "TunvireoVPN.version"), $verDot, (New-Object System.Text.UTF8Encoding($false)))
} finally {
    Pop-Location
}

Write-Host "Generated Windows icons, WiX bitmaps, manifest, and resource files: $resOut, $helperResOut"
Get-ChildItem $resDir -Filter "*.ico" | Select-Object Name, Length | Format-Table -AutoSize
