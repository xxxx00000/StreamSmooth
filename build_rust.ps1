param(
  [string]$OutputName = "StreamSmooth"
)
$ErrorActionPreference = "Stop"

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) {
  $env:PATH = "$cargoBin;$env:PATH"
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
  cargo build --release
  if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release failed with exit code $LASTEXITCODE"
  }

  $srcExe = Join-Path $root "target\release\StreamSmooth.exe"
  if (-not (Test-Path $srcExe)) {
    throw "Missing built binary: $srcExe"
  }

  $distDir = Join-Path $root "dist"
  if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
  }

  $targetExe = Join-Path $distDir "$OutputName.exe"
  $copied = $false
  if (Test-Path $targetExe) {
    try {
      $fs = [System.IO.File]::Open($targetExe, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
      $fs.Close()
      Copy-Item -Path $srcExe -Destination $targetExe -Force
      $copied = $true
    } catch {
      Write-Warning "Target $targetExe is currently locked by a running instance; falling back to StreamSmooth-rs.exe"
    }
  } else {
    Copy-Item -Path $srcExe -Destination $targetExe -Force
    $copied = $true
  }

  if (-not $copied) {
    $fallbackExe = Join-Path $distDir "StreamSmooth-rs.exe"
    Copy-Item -Path $srcExe -Destination $fallbackExe -Force
    $targetExe = $fallbackExe
  }

  # Embed assets\app_icon.ico into PE .rsrc (RT_ICON + RT_GROUP_ICON)
  $icoPath = Join-Path $root "assets\app_icon.ico"
  if (-not (Test-Path $icoPath)) {
    throw "Missing icon file: $icoPath"
  }

  $csSource = @"
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class PeIconEmbedder {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr BeginUpdateResourceW(string pFileName, bool bDeleteExistingResources);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateResourceW(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool EndUpdateResourceW(IntPtr hUpdate, bool fDiscard);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[] phiconLarge, IntPtr[] phiconSmall, uint nIcons);

    [DllImport("shell32.dll")]
    static extern void SHChangeNotify(uint wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    const int RT_ICON = 3;
    const int RT_GROUP_ICON = 14;
    const ushort LANG_US = 0x0409;

    public static uint EmbedAndVerify(string exePath, string icoPath) {
        byte[] ico = File.ReadAllBytes(icoPath);
        if (ico.Length < 6) throw new InvalidDataException("ICO too short");
        ushort reserved = BitConverter.ToUInt16(ico, 0);
        ushort type = BitConverter.ToUInt16(ico, 2);
        ushort count = BitConverter.ToUInt16(ico, 4);
        if (reserved != 0 || type != 1 || count == 0)
            throw new InvalidDataException("Invalid ICO header");
        if (ico.Length < 6 + count * 16)
            throw new InvalidDataException("ICO directory truncated");

        IntPtr hUpdate = BeginUpdateResourceW(exePath, false);
        if (hUpdate == IntPtr.Zero)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "BeginUpdateResourceW failed");

        bool committed = false;
        try {
            byte[] grp = new byte[6 + count * 14];
            Buffer.BlockCopy(ico, 0, grp, 0, 6);

            for (int i = 0; i < count; i++) {
                int entryOff = 6 + i * 16;
                int grpOff = 6 + i * 14;
                uint bytesInRes = BitConverter.ToUInt32(ico, entryOff + 8);
                uint imgOff = BitConverter.ToUInt32(ico, entryOff + 12);
                if (imgOff + bytesInRes > ico.Length)
                    throw new InvalidDataException("ICO image entry out of bounds");

                byte[] imgData = new byte[bytesInRes];
                Buffer.BlockCopy(ico, (int)imgOff, imgData, 0, (int)bytesInRes);

                ushort iconId = (ushort)(i + 1);
                if (!UpdateResourceW(hUpdate, (IntPtr)RT_ICON, (IntPtr)iconId, LANG_US, imgData, bytesInRes))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "UpdateResourceW RT_ICON failed");

                // Copy first 12 bytes of ICONDIRENTRY to GRPICONDIRENTRY, then 2-byte nID
                Buffer.BlockCopy(ico, entryOff, grp, grpOff, 12);
                byte[] idBytes = BitConverter.GetBytes(iconId);
                grp[grpOff + 12] = idBytes[0];
                grp[grpOff + 13] = idBytes[1];
            }

            if (!UpdateResourceW(hUpdate, (IntPtr)RT_GROUP_ICON, (IntPtr)1, LANG_US, grp, (uint)grp.Length))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "UpdateResourceW RT_GROUP_ICON failed");

            if (!EndUpdateResourceW(hUpdate, false))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "EndUpdateResourceW failed");
            committed = true;
        } finally {
            if (!committed) EndUpdateResourceW(hUpdate, true);
        }

        uint extracted = ExtractIconExW(exePath, -1, null, null, 0);
        if (extracted < 1)
            throw new InvalidOperationException("ExtractIconExW returned 0 after embedding icon");

        SHChangeNotify(0x08000000, 0x0000, IntPtr.Zero, IntPtr.Zero);
        return extracted;
    }
}
"@
  Add-Type -TypeDefinition $csSource -Language CSharp
  $iconCount = [PeIconEmbedder]::EmbedAndVerify($targetExe, $icoPath)
  Write-Output "ICON_VERIFIED: count=$iconCount"

  $sizeMb = [math]::Round((Get-Item $targetExe).Length / 1MB, 2)
  Write-Output "BUILT: $targetExe ($sizeMb MB)"
} finally {
  Pop-Location
}
