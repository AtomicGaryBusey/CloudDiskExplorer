# Ground truth for EFS ciphertext length: export T:\efs\secret.txt with the EFS backup API
# (OpenEncryptedFileRaw/ReadEncryptedFileRaw, no key needed) and report where byte sequences read
# from the snapshot by cdexp appear in the export. $Probes: @(@(fileOffset, "hex"), ...).
param($Probes = @())
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Runtime.InteropServices;
public static class EfsRaw {
  public delegate int ExportCallback(IntPtr pbData, IntPtr pvCallbackContext, uint ulLength);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int OpenEncryptedFileRaw(string name, uint flags, out IntPtr ctx);
  [DllImport("advapi32.dll")] public static extern int ReadEncryptedFileRaw(ExportCallback cb, IntPtr ctx, IntPtr pvContext);
  [DllImport("advapi32.dll")] public static extern void CloseEncryptedFileRaw(IntPtr ctx);
  public static MemoryStream Buffer = new MemoryStream();
  public static int Cb(IntPtr p, IntPtr c, uint n) { byte[] b = new byte[n]; Marshal.Copy(p, b, 0, (int)n); Buffer.Write(b, 0, (int)n); return 0; }
  public static byte[] Export(string path) {
    IntPtr ctx; int r = OpenEncryptedFileRaw(path, 0, out ctx); if (r != 0) throw new Exception("open " + r);
    ExportCallback cb = Cb; r = ReadEncryptedFileRaw(cb, IntPtr.Zero, ctx); CloseEncryptedFileRaw(ctx);
    if (r != 0) throw new Exception("read " + r); return Buffer.ToArray(); }
}
"@
$raw = [EfsRaw]::Export("T:\efs\secret.txt")
"export length: " + $raw.Length
$hex = -join ($raw | ForEach-Object { $_.ToString("x2") })
foreach ($p in $Probes) { $i = $hex.IndexOf($p[1]); "probe at file offset {0}: found at export byte {1}" -f $p[0], ($(if ($i -ge 0) { $i / 2 } else { -1 })) }
