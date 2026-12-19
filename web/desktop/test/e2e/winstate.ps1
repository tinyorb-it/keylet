# Window state and real mouse input for chrome-probe.mjs (Windows only): state, size, restore, drag, dbl, shot.
param([string]$op = "state", [int]$x = 0, [int]$y = 0, [int]$dx = 0, [int]$dy = 0, [string]$out = "")
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class U {
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int ht, bool r);
  [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint f);
  public static void Front(IntPtr h) { SetWindowPos(h, new IntPtr(-1), 0, 0, 0, 0, 3); SetWindowPos(h, new IntPtr(-2), 0, 0, 0, 0, 3); SetForegroundWindow(h); }
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, int x, int y, uint d, IntPtr e);
  [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
  [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int i);
  public delegate bool P(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(P f, IntPtr l);
  [DllImport("user32.dll")] public static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  public static IntPtr Find(int pid) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => { int p; GetWindowThreadProcessId(h, out p); if (p != pid) return true;
      var t = new System.Text.StringBuilder(64); GetWindowText(h, t, 64);
      if (t.ToString() == "Keylet" && IsWindowVisible(h) && (GetWindowLong(h, -16) & 0x00040000) != 0) { found = h; return false; }
      return true; }, IntPtr.Zero);
    return found;
  }
  public struct R { public int L, T, Rt, B; }
}
'@
$h = [U]::Find((Get-Process keylet | Select-Object -First 1).Id)
$r = New-Object U+R; if ($h -ne [IntPtr]::Zero) { [U]::GetWindowRect($h, [ref]$r) | Out-Null }
if ($op -eq "visible") { "visible=$($h -ne [IntPtr]::Zero)"; exit 0 }
switch ($op) {
  "close" { [U]::SendMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; "ok" }
  "state" { $style = [U]::GetWindowLong($h, -16); "iconic=$([U]::IsIconic($h)) zoomed=$([U]::IsZoomed($h)) rect=$($r.L),$($r.T),$($r.Rt),$($r.B) caption=$(($style -band 0x00C00000) -eq 0x00C00000) thickframe=$(($style -band 0x00040000) -ne 0)" }
  "size" { [U]::MoveWindow($h, $r.L, $r.T, $x, $y, $true) | Out-Null; "ok" }
  "restore" { [U]::ShowWindow($h, 9) | Out-Null; [U]::SetForegroundWindow($h) | Out-Null; "ok" }
  "drag" { [U]::Front($h); Start-Sleep -Milliseconds 200
    $sx = $r.L + $x; $sy = $r.T + $y; [U]::SetCursorPos($sx, $sy); Start-Sleep -Milliseconds 100
    [U]::mouse_event(2, 0, 0, 0, [IntPtr]::Zero); Start-Sleep -Milliseconds 150
    for ($i = 1; $i -le 10; $i++) { [U]::SetCursorPos($sx + [int]($dx * $i / 10), $sy + [int]($dy * $i / 10)); Start-Sleep -Milliseconds 30 }
    [U]::mouse_event(4, 0, 0, 0, [IntPtr]::Zero); Start-Sleep -Milliseconds 300
    $r2 = New-Object U+R; [U]::GetWindowRect($h, [ref]$r2) | Out-Null; "moved=$($r2.L - $r.L),$($r2.T - $r.T)" }
  "dbl" { [U]::Front($h); Start-Sleep -Milliseconds 200; [U]::SetCursorPos($r.L + $x, $r.T + $y)
    1..2 | ForEach-Object { [U]::mouse_event(2,0,0,0,[IntPtr]::Zero); [U]::mouse_event(4,0,0,0,[IntPtr]::Zero); Start-Sleep -Milliseconds 60 }; Start-Sleep -Milliseconds 500; "zoomed=$([U]::IsZoomed($h))" }
  "shot" { $w = $r.Rt - $r.L; $ht = $r.B - $r.T; $bmp = New-Object System.Drawing.Bitmap $w, $ht; $g = [System.Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc(); [U]::PrintWindow($h, $dc, 2) | Out-Null; $g.ReleaseHdc($dc); $bmp.Save($out); "saved ${w}x${ht}" }
}
