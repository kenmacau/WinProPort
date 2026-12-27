# 从 src\WinProPort\Assets 的 SVG 原稿重新生成 app.ico、notice.ico 和 alert.ico。只用 Windows 自带的 WPF，不用装别的软件。
# 24 像素及以下用 *-small.svg（简化图），32 像素及以上用完整图。
#   tools\make-icons.ps1                  只和现有 ico 比较，不写文件
#   tools\make-icons.ps1 -OutDir <目录>   重新生成到这个目录；改了原稿后再复制到 Assets
# 仓库里的 ico 是定稿，这里重画的边缘像素会有很小的差别。
# 只认原稿用到的 rect、circle、path 和线性渐变；原稿加了别的元素会报错，不会悄悄漏画。
param([string]$OutDir)
$ErrorActionPreference = 'Stop'
$Check = -not $OutDir
Add-Type -AssemblyName PresentationCore, WindowsBase
$assets = "$PSScriptRoot\..\src\WinProPort\Assets"
$sizes = 16, 20, 24, 32, 40, 48, 64, 256
$inv = [Globalization.CultureInfo]::InvariantCulture
function Num($v, $default = 0) { if ("$v" -eq '') { [double]$default } else { [double]::Parse($v, $inv) } }

function Get-Brush($e, [string]$name, $defs) {
    $v = $e.GetAttribute($name)
    if ($v -eq '' -or $v -eq 'none') { return $null }
    if ($v -match '^url\(#(.+)\)$') {
        $g = $defs[$Matches[1]]
        $b = New-Object Windows.Media.LinearGradientBrush
        $b.StartPoint = New-Object Windows.Point (Num $g.x1), (Num $g.y1); $b.EndPoint = New-Object Windows.Point (Num $g.x2), (Num $g.y2)
        foreach ($s in $g.stop) {
            $c = [Windows.Media.ColorConverter]::ConvertFromString($s.GetAttribute('stop-color')); $c.A = [byte][Math]::Round(255 * (Num $s.GetAttribute('stop-opacity') 1))
            $b.GradientStops.Add((New-Object Windows.Media.GradientStop $c, (Num $s.offset)))
        }
        return $b
    }
    if ($v -match '^#([0-9a-fA-F])([0-9a-fA-F])([0-9a-fA-F])$') { $v = '#' + $Matches[1] * 2 + $Matches[2] * 2 + $Matches[3] * 2 }
    $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($v))
    $b.Opacity = Num $e.GetAttribute("$name-opacity") 1
    return $b
}

function New-Frame([string]$svg, [int]$size) {
    $root = ([xml](Get-Content -Raw -Encoding UTF8 $svg)).DocumentElement
    $defs = @{}; foreach ($g in $root.defs.linearGradient) { $defs[$g.id] = $g }
    $v = New-Object Windows.Media.DrawingVisual; $dc = $v.RenderOpen()
    $dc.PushTransform((New-Object Windows.Media.ScaleTransform ($size / 256.0), ($size / 256.0)))
    foreach ($e in $root.ChildNodes) {
        if ($e.LocalName -eq 'defs') { continue }
        $geo = switch ($e.LocalName) {
            'rect' { $r = Num $e.rx; New-Object Windows.Media.RectangleGeometry (New-Object Windows.Rect (Num $e.x), (Num $e.y), (Num $e.width), (Num $e.height)), $r, $r }
            'circle' { New-Object Windows.Media.EllipseGeometry (New-Object Windows.Point (Num $e.cx), (Num $e.cy)), (Num $e.r), (Num $e.r) }
            'path' { [Windows.Media.Geometry]::Parse($e.d) }
            default { throw "不认识的元素：$($e.LocalName)" }
        }
        $pen = $null; $stroke = Get-Brush $e 'stroke' $defs
        if ($stroke) {
            $pen = New-Object Windows.Media.Pen $stroke, (Num $e.GetAttribute('stroke-width') 1)
            if ($e.GetAttribute('stroke-linecap') -eq 'round') { $pen.StartLineCap = $pen.EndLineCap = 'Round' }
        }
        $dc.DrawGeometry((Get-Brush $e 'fill' $defs), $pen, $geo)
    }
    $dc.Close()
    $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap $size, $size, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $bmp.Render($v)
    return $bmp
}

function Get-Pixels($bmp) {
    $c = New-Object Windows.Media.Imaging.FormatConvertedBitmap $bmp, ([Windows.Media.PixelFormats]::Pbgra32), $null, 0
    $a = New-Object byte[] ($c.PixelWidth * $c.PixelHeight * 4); $c.CopyPixels($a, $c.PixelWidth * 4, 0)
    return ,$a
}

$bad = 0
foreach ($n in 'app', 'notice', 'alert') {
    $frames = @(foreach ($s in $sizes) { New-Frame (Join-Path $assets $(if ($s -le 24) { "$n-small.svg" } else { "$n.svg" })) $s })
    if ($Check) {
        $fs = [IO.File]::OpenRead((Join-Path $assets "$n.ico"))
        $old = (New-Object Windows.Media.Imaging.IconBitmapDecoder $fs, 'None', 'OnLoad').Frames; $fs.Close()
        for ($i = 0; $i -lt $sizes.Count; $i++) {
            $f = $old | Where-Object { $_.PixelWidth -eq $sizes[$i] }
            $x = Get-Pixels $f; $y = Get-Pixels $frames[$i]; $sum = 0
            for ($k = 0; $k -lt $x.Length; $k++) { $sum += [Math]::Abs($x[$k] - $y[$k]) }
            $avg = $sum / $x.Length; if ($avg -gt 6) { $bad++ }
            '{0,-6} {1,3} 像素：平均相差 {2:0.0}（满分 255）' -f $n, $sizes[$i], $avg
        }
        continue
    }
    $png = @(foreach ($f in $frames) {
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($f))
        $ms = New-Object IO.MemoryStream; $enc.Save($ms); ,$ms.ToArray()
    })
    $w = New-Object IO.BinaryWriter ([IO.File]::Create((Join-Path (Resolve-Path $OutDir) "$n.ico")))
    $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count); $off = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $b = [byte]($sizes[$i] % 256); $w.Write($b); $w.Write($b); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32)
        $w.Write([uint32]$png[$i].Length); $w.Write([uint32]$off); $off += $png[$i].Length
    }
    foreach ($m in $png) { $w.Write([byte[]]$m) }
    $w.Close()
}
if ($Check) { if ($bad) { throw "$bad 张和原稿差别太大，ico 可能不是由这些 SVG 生成的" } else { '和 SVG 原稿一致' } }
