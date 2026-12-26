param([int]$ProcId, [int]$Seconds = 25, [int]$Step = 5)
$p = Get-Process -Id $ProcId; $c0 = $p.TotalProcessorTime.TotalMilliseconds; $sw = [Diagnostics.Stopwatch]::StartNew()
while ($true) {
    $p.Refresh(); $gdi = 0
    "{0,5:0}s handles={1} threads={2} ws={3:0.0}MB private={4:0.0}MB cpu={5:0.00}%/machine {6:0.0}%/core" -f $sw.Elapsed.TotalSeconds, $p.HandleCount, $p.Threads.Count, ($p.WorkingSet64/1MB), ($p.PrivateMemorySize64/1MB), (($p.TotalProcessorTime.TotalMilliseconds-$c0)/$sw.Elapsed.TotalMilliseconds*100/[Environment]::ProcessorCount), (($p.TotalProcessorTime.TotalMilliseconds-$c0)/$sw.Elapsed.TotalMilliseconds*100)
    if ($sw.Elapsed.TotalSeconds -ge $Seconds) { break }
    Start-Sleep $Step
}
