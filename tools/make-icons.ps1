# 生成 app.ico / alert.ico（雷达图案，多尺寸 PNG 压入 ICO）。只在改图标时运行。
param([string]$OutDir = "$PSScriptRoot\..\src\WinProPort\Assets")
Add-Type -AssemblyName System.Drawing
function New-Png([int]$s, [bool]$alert) {
    $bmp = New-Object Drawing.Bitmap $s, $s
    $g = [Drawing.Graphics]::FromImage($bmp); $g.SmoothingMode = 'AntiAlias'; $k = $s / 64.0
    $bg = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 14, 26, 44))
    $g.FillEllipse($bg, 1*$k, 1*$k, 62*$k, 62*$k)
    $c = [Drawing.Color]::FromArgb(255, 53, 194, 255)
    $sweep = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(110, 53, 194, 255))
    $g.FillPie($sweep, 5*$k, 5*$k, 54*$k, 54*$k, -90, 60)
    $p = New-Object Drawing.Pen $c, ([Math]::Max(1.2, 4*$k)); $g.DrawEllipse($p, 4*$k, 4*$k, 56*$k, 56*$k)
    if ($s -ge 24) { $p2 = New-Object Drawing.Pen $c, (2.5*$k); $g.DrawEllipse($p2, 18*$k, 18*$k, 28*$k, 28*$k) }
    $d = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 61, 220, 151)); $g.FillEllipse($d, 26*$k, 26*$k, 12*$k, 12*$k)
    if ($alert) { $r = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 255, 92, 108)); $g.FillEllipse($r, 34*$k, 0, 30*$k, 30*$k) }
    $g.Dispose(); $ms = New-Object IO.MemoryStream; $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    return ,$ms.ToArray()
}
foreach ($n in 'app', 'alert') {
    $sizes = 16, 20, 24, 32, 40, 48, 64, 256
    $imgs = @(foreach ($s in $sizes) { ,(New-Png $s ($n -eq 'alert')) })
    $fs = [IO.File]::Create((Join-Path $OutDir "$n.ico")); $w = New-Object IO.BinaryWriter $fs
    $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count); $off = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $b = [byte]($sizes[$i] % 256); $w.Write($b); $w.Write($b); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32)
        $w.Write([uint32]$imgs[$i].Length); $w.Write([uint32]$off); $off += $imgs[$i].Length
    }
    foreach ($m in $imgs) { $w.Write([byte[]]$m) }
    $w.Close()
}
