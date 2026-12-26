# 自测辅助：只操作指定 PID 的窗口。用法见各参数；截图用 DPI 感知的物理像素。
param([int]$ProcId, [string]$Shot, [switch]$Screen, [string]$Invoke, [string]$Select, [string]$Name, [string]$Text, [string]$SetOn, [string]$Row, [string]$Window = '端口监控', [string]$State, [switch]$List)
Add-Type -AssemblyName System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class U {
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
  [DllImport("user32.dll")] static extern bool EnumWindows(P p, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  delegate bool P(IntPtr h, IntPtr l);
  public struct R { public int L,T,Rt,B; }
  public static List<KeyValuePair<IntPtr,string>> Windows(uint pid) { var l=new List<KeyValuePair<IntPtr,string>>();
    EnumWindows((h,x)=>{ uint p; GetWindowThreadProcessId(h,out p); if(p==pid&&IsWindowVisible(h)){var s=new StringBuilder(200);GetWindowText(h,s,200);l.Add(new KeyValuePair<IntPtr,string>(h,s.ToString()));} return true;},IntPtr.Zero); return l; }
}
'@
[void][U]::SetProcessDpiAwarenessContext([IntPtr]-4)
$wins = [U]::Windows($ProcId)
if ($List) { foreach ($w in $wins) { $r = New-Object U+R; [void][U]::GetWindowRect($w.Key, [ref]$r); "$($w.Key) '$($w.Value)' $($r.L),$($r.T) - $($r.Rt),$($r.B)" }; "screen $([U]::GetSystemMetrics(0))x$([U]::GetSystemMetrics(1))" }
$h = ($wins | Where-Object { $_.Value -like "*$Window*" } | Select-Object -First 1).Key
if (-not $h) { "no window like $Window"; exit 1 }
if ($State) { [void][U]::ShowWindow($h, @{max = 3; min = 6; restore = 9 }[$State]); Start-Sleep -Milliseconds 700 }
$A = [Windows.Automation.AutomationElement]
function Find([string]$id, [string]$nm) {
    $root = $A::FromHandle($h)
    if ($id) { $c = New-Object Windows.Automation.PropertyCondition($A::AutomationIdProperty, $id) } else { $c = New-Object Windows.Automation.PropertyCondition($A::NameProperty, $nm) }
    $root.FindFirst('Descendants', $c)
}
if ($SetOn) { $e = Find $SetOn; $e.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text) }
if ($Select) { $e = Find $Select; $e.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select() }
if ($Row) {
    $c = New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty, [Windows.Automation.ControlType]::DataItem)
    $e = $A::FromHandle($h).FindAll('Descendants', $c) | Where-Object { $_.Current.Name -like "*$Row*" } | Select-Object -First 1
    $e.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select(); Start-Sleep -Milliseconds 300
}
if ($Invoke -or $Name) {
    $e = Find $Invoke $Name; if (-not $e) { "not found"; exit 1 }
    $p = $null
    if ($e.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke() } else { $e.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle() }
}
if ($Shot) {
    Start-Sleep -Milliseconds 700
    if ($Screen) { $x = 0; $y = 0; $wd = [U]::GetSystemMetrics(0); $ht = [U]::GetSystemMetrics(1) }
    else { $r = New-Object U+R; [void][U]::GetWindowRect($h, [ref]$r); $x = $r.L; $y = $r.T; $wd = $r.Rt - $r.L; $ht = $r.B - $r.T }
    $b = New-Object Drawing.Bitmap $wd, $ht; $g = [Drawing.Graphics]::FromImage($b)
    if ($Screen) { $g.CopyFromScreen($x, $y, 0, 0, $b.Size) } else { $dc = $g.GetHdc(); [void][U]::PrintWindow($h, $dc, 2); $g.ReleaseHdc($dc) }
    $b.Save($Shot); "$wd x $ht @ $x,$y"
}
