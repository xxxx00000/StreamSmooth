"""Generate StreamSmooth iOS 26 Liquid Glass multi-resolution .ico and .png assets."""

from __future__ import annotations

import struct
import subprocess
import tempfile
from pathlib import Path

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
ICON_SIZES = (256, 128, 64, 48, 32, 16)


def _render_png_frames(out_dir: Path) -> list[tuple[int, bytes]]:
    """Use .NET System.Drawing to render a 512x512 Liquid Glass Squircle and high-quality downsamples."""
    sizes_ps = ",".join(str(s) for s in ICON_SIZES)
    out_dir_ps = str(out_dir).replace("'", "''")

    ps_script = rf"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Drawing

function New-SquirclePath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {{
    $path = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $d = [float]($r * 2.0)
    $path.AddArc($x, $y, $d, $d, [float]180, [float]90)
    $path.AddArc([float]($x + $w - $d), $y, $d, $d, [float]270, [float]90)
    $path.AddArc([float]($x + $w - $d), [float]($y + $h - $d), $d, $d, [float]0, [float]90)
    $path.AddArc($x, [float]($y + $h - $d), $d, $d, [float]90, [float]90)
    $path.CloseFigure()
    return ,$path
}}

$masterSize = 512
$bmp = [System.Drawing.Bitmap]::new($masterSize, $masterSize, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
$g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.Clear([System.Drawing.Color]::Transparent)

[float]$pad = 22.0
[float]$box = $masterSize - 2.0 * $pad
$squircle = New-SquirclePath $pad $pad $box $box ([float]116.0)

# 1. Deep sapphire -> iOS blue -> glacier cyan diagonal glass gradient
$p0 = [System.Drawing.PointF]::new($pad, $pad)
$p1 = [System.Drawing.PointF]::new([float]($pad + $box), [float]($pad + $box))
$bgBrush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
    $p0, $p1,
    [System.Drawing.Color]::FromArgb(255, 11, 31, 75),
    [System.Drawing.Color]::FromArgb(255, 48, 213, 245)
)
$cb = [System.Drawing.Drawing2D.ColorBlend]::new(3)
$cb.Colors = [System.Drawing.Color[]]@(
    [System.Drawing.Color]::FromArgb(255, 11, 31, 75),
    [System.Drawing.Color]::FromArgb(255, 10, 132, 255),
    [System.Drawing.Color]::FromArgb(255, 48, 213, 245)
)
$cb.Positions = [float[]]@(0.0, 0.52, 1.0)
$bgBrush.InterpolationColors = $cb
$g.FillPath($bgBrush, $squircle)

# Clip interior optical effects to squircle
$g.SetClip($squircle)

# 2. Subtle top optical glass sheen (diagonal soft highlight fading smoothly to 0)
$sheenBrush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
    [System.Drawing.PointF]::new($pad, $pad),
    [System.Drawing.PointF]::new([float]($pad + 260), [float]($pad + 280)),
    [System.Drawing.Color]::FromArgb(78, 255, 255, 255),
    [System.Drawing.Color]::FromArgb(0, 255, 255, 255)
)
$g.FillPath($sheenBrush, $squircle)

# 3. Inner liquid glass lens disk
$lensBrush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
    [System.Drawing.PointF]::new(96, 96),
    [System.Drawing.PointF]::new(416, 416),
    [System.Drawing.Color]::FromArgb(62, 255, 255, 255),
    [System.Drawing.Color]::FromArgb(14, 255, 255, 255)
)
$g.FillEllipse($lensBrush, [float]96, [float]96, [float]320, [float]320)
$lensRim = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(130, 255, 255, 255), [float]3.5)
$g.DrawEllipse($lensRim, [float]96, [float]96, [float]320, [float]320)

# 4. Twin fluid streaming wave arcs on right
$wavePen1 = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(215, 255, 255, 255), [float]15.0)
$wavePen1.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$wavePen1.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$g.DrawArc($wavePen1, [float]226, [float]194, [float]110, [float]124, [float]-48, [float]96)

$wavePen2 = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(145, 215, 250, 255), [float]13.0)
$wavePen2.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$wavePen2.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$g.DrawArc($wavePen2, [float]248, [float]162, [float]128, [float]188, [float]-44, [float]88)

# 5. Rounded SF-style frosted play triangle
$triShadow = [System.Drawing.PointF[]]@(
    [System.Drawing.PointF]::new(178, 186),
    [System.Drawing.PointF]::new(178, 334),
    [System.Drawing.PointF]::new(298, 260)
)
$triPathShadow = [System.Drawing.Drawing2D.GraphicsPath]::new()
$triPathShadow.AddPolygon($triShadow)
$shadowBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(38, 0, 20, 60))
$g.FillPath($shadowBrush, $triPathShadow)

$triPts = [System.Drawing.PointF[]]@(
    [System.Drawing.PointF]::new(174, 182),
    [System.Drawing.PointF]::new(174, 330),
    [System.Drawing.PointF]::new(294, 256)
)
$triPath = [System.Drawing.Drawing2D.GraphicsPath]::new()
$triPath.AddPolygon($triPts)
$triBrush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
    [System.Drawing.PointF]::new(174, 182),
    [System.Drawing.PointF]::new(294, 330),
    [System.Drawing.Color]::FromArgb(255, 255, 255, 255),
    [System.Drawing.Color]::FromArgb(220, 224, 248, 255)
)
$triEdge = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(255, 255, 255, 255), [float]18.0)
$triEdge.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$g.DrawPath($triEdge, $triPath)
$g.FillPath($triBrush, $triPath)

$g.ResetClip()

# 7. Specular top-rim glass border highlight
$rimBrush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
    $p0,
    [System.Drawing.PointF]::new($pad, [float]($pad + $box)),
    [System.Drawing.Color]::FromArgb(215, 255, 255, 255),
    [System.Drawing.Color]::FromArgb(55, 255, 255, 255)
)
$rimPen = [System.Drawing.Pen]::new($rimBrush, [float]6.0)
$g.DrawPath($rimPen, $squircle)

# Downsample to target PNG sizes
foreach ($sz in @({sizes_ps})) {{
    $dst = [System.Drawing.Bitmap]::new($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $dg = [System.Drawing.Graphics]::FromImage($dst)
    $dg.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $dg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $dg.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $dg.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $dg.DrawImage($bmp, 0, 0, $sz, $sz)
    $outPath = Join-Path '{out_dir_ps}' ("icon_" + $sz + ".png")
    $dst.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $dg.Dispose()
    $dst.Dispose()
}}

$g.Dispose()
$bmp.Dispose()
"""
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=25,
        creationflags=CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Icon rendering failed: {proc.stderr.strip()}")

    frames: list[tuple[int, bytes]] = []
    for sz in ICON_SIZES:
        png_bytes = (out_dir / f"icon_{sz}.png").read_bytes()
        frames.append((sz, png_bytes))
    return frames


def pack_ico(frames: list[tuple[int, bytes]]) -> bytes:
    """Pack PNG frames into a standard Windows multi-resolution ICO binary."""
    count = len(frames)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    entries: list[bytes] = []
    payloads: list[bytes] = []

    for sz, png in frames:
        dim = 0 if sz >= 256 else sz
        entry = struct.pack(
            "<BBBBHHII",
            dim,        # width (0 means 256)
            dim,        # height (0 means 256)
            0,          # color count
            0,          # reserved
            1,          # color planes
            32,         # bits per pixel
            len(png),   # size in bytes
            offset,     # offset in file
        )
        entries.append(entry)
        payloads.append(png)
        offset += len(png)

    return header + b"".join(entries) + b"".join(payloads)


def generate_icons(assets_dir: Path | None = None) -> tuple[Path, Path]:
    """Generate assets/app_icon.ico and assets/app_icon.png and return their paths."""
    target_dir = Path(assets_dir) if assets_dir else Path(__file__).resolve().parent
    target_dir.mkdir(parents=True, exist_ok=True)
    ico_path = target_dir / "app_icon.ico"
    png_path = target_dir / "app_icon.png"

    with tempfile.TemporaryDirectory() as tmp:
        frames = _render_png_frames(Path(tmp))
        ico_bytes = pack_ico(frames)
        ico_path.write_bytes(ico_bytes)
        # Save 256x256 master PNG
        png_path.write_bytes(frames[0][1])

    return ico_path, png_path


if __name__ == "__main__":
    ico, png = generate_icons()
    print(f"Generated: {ico} ({ico.stat().st_size} bytes), {png} ({png.stat().st_size} bytes)")
