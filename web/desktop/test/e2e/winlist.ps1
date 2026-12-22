# Lists the visible top-level windows of keylet.exe in z-order (front first): title, rect, topmost, cloaked.
Add-Type @'
using System; using System.Collections.Generic; using System.Text; using System.Runtime.InteropServices;
public static class W {
  delegate bool P(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(P f, IntPtr l);
  [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int a, out int v, int s);
  public struct R { public int L,T,Rt,B; }
  public static List<string> List(HashSet<int> pids) {
    var o = new List<string>(); int z = 0;
    EnumWindows((h, l) => { z++; int p; GetWindowThreadProcessId(h, out p);
      if (pids.Contains(p) && IsWindowVisible(h)) { var t = new StringBuilder(64); GetWindowText(h, t, 64); R r; GetWindowRect(h, out r); int c; DwmGetWindowAttribute(h, 14, out c, 4);
        o.Add("z=" + z + " '" + t + "' rect=" + r.L + "," + r.T + "," + r.Rt + "," + r.B + " topmost=" + ((GetWindowLong(h, -20) & 8) != 0) + " cloaked=" + c); }
      return true; }, IntPtr.Zero);
    return o;
  }
}
'@
$ids = New-Object 'System.Collections.Generic.HashSet[int]'
Get-Process keylet | ForEach-Object { [void]$ids.Add($_.Id) }
[W]::List($ids)
