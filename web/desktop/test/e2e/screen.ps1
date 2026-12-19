# Native screenshots for the round 8 checks (Windows only): the whole primary screen, or a rectangle.
#   screen.ps1 -out file.png                      the whole primary screen
#   screen.ps1 -out file.png -x 1400 -y 600 -w 520 -h 480   a rectangle (physical pixels)
#   screen.ps1 -op cursor -x 100 -y 100            move the pointer
#   screen.ps1 -op screens                         work area then bounds of every screen, one per line
#   screen.ps1 -op info                            screen size, work area, DPI scale
param([string]$op = "shot", [string]$out = "", [int]$x = -1, [int]$y = -1, [int]$w = 0, [int]$h = 0)
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class D { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); }
'@
[D]::SetProcessDPIAware() | Out-Null
$s = [System.Windows.Forms.Screen]::PrimaryScreen
if ($op -eq "cursor") { [D]::SetCursorPos($x, $y) | Out-Null; "cursor=$x,$y"; exit 0 }
if ($op -eq "screens") { [System.Windows.Forms.Screen]::AllScreens | ForEach-Object { "$($_.WorkingArea.X),$($_.WorkingArea.Y),$($_.WorkingArea.Width),$($_.WorkingArea.Height),$($_.Bounds.X),$($_.Bounds.Y),$($_.Bounds.Width),$($_.Bounds.Height)" }; exit 0 }
if ($op -eq "info") {
  "bounds=$($s.Bounds.X),$($s.Bounds.Y),$($s.Bounds.Width),$($s.Bounds.Height) work=$($s.WorkingArea.X),$($s.WorkingArea.Y),$($s.WorkingArea.Width),$($s.WorkingArea.Height) screens=$([System.Windows.Forms.Screen]::AllScreens.Count)"
  exit 0
}
if ($x -lt 0) { $x = $s.Bounds.X; $y = $s.Bounds.Y; $w = $s.Bounds.Width; $h = $s.Bounds.Height }
$bmp = New-Object System.Drawing.Bitmap $w, $h
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($x, $y, 0, 0, $bmp.Size)
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
"saved $out"
