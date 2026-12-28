# A WIM made by Windows' DISM whose files have different owners and access lists, for tests/test_wim.py, and what Windows says
# of each (wim-owners.json: security descriptors as SDDL). Run as SYSTEM or an administrator in Windows 10 or later:
#   powershell -NoProfile -ExecutionPolicy Bypass -File make-wim-owners.ps1 -Out C:\cdexp-scratch\wimowners
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$src = Join-Path $Out 'src'
New-Item -ItemType Directory -Force $src, "$src\folder" | Out-Null
$sddl = [ordered]@{
  'plain.txt'         = 'O:BAG:SYD:P(A;;FA;;;BA)(A;;0x1200a9;;;BU)'
  'denied.txt'        = 'O:SYG:BAD:P(D;;FA;;;S-1-5-21-1111111111-2222222222-3333333333-1001)(A;;0x1301bf;;;AU)(A;;FR;;;WD)'
  'of a user.txt'     = 'O:S-1-5-21-1111111111-2222222222-3333333333-1001G:S-1-5-21-1111111111-2222222222-3333333333-513D:P(A;;FA;;;S-1-5-21-1111111111-2222222222-3333333333-1001)(A;;0x20002;;;SY)'
  'nobody.txt'        = 'O:BAG:SYD:P'
  'everybody.txt'     = 'O:BAG:SYD:NO_ACCESS_CONTROL'
  'audited.txt'       = 'O:BAG:SYD:P(A;;FA;;;BA)S:P(AU;SAFA;FA;;;WD)'
  'folder'            = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICIIO;GRGX;;;BU)(A;;0x120089;;;BU)' }
foreach ($name in $sddl.Keys) { if ($name -ne 'folder') { [IO.File]::WriteAllText("$src\$name", "the file $name") } }
[IO.File]::WriteAllText("$src\folder\below.txt", 'takes what its folder gives')
Add-Type -Namespace W -Name S -MemberDefinition @'
[DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, int r, out IntPtr d, IntPtr n);
[DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr d, int r, int w, out IntPtr s, IntPtr n);
[DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool SetFileSecurityW(string f, int w, IntPtr d);
[DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool GetFileSecurityW(string f, int w, byte[] d, int n, out int need);
[DllImport("advapi32", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, int a, out IntPtr t);
[DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string s, string n, out long l);
[StructLayout(LayoutKind.Sequential, Pack=1)] struct TP { public int n; public long l; public int a; }
[DllImport("advapi32", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP p, int l, IntPtr o, IntPtr r);
[DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
public static void Enable(string name) { IntPtr t; TP p; p.n = 1; p.a = 2; OpenProcessToken(GetCurrentProcess(), 0x28, out t); LookupPrivilegeValueW(null, name, out p.l); AdjustTokenPrivileges(t, false, ref p, 0, IntPtr.Zero, IntPtr.Zero); }
'@
'SeRestorePrivilege', 'SeBackupPrivilege', 'SeSecurityPrivilege', 'SeTakeOwnershipPrivilege' | ForEach-Object { [W.S]::Enable($_) }
$what = 0x0F      # owner, group, access list, audit list
foreach ($name in $sddl.Keys) {
  $d = [IntPtr]::Zero
  if (-not [W.S]::ConvertStringSecurityDescriptorToSecurityDescriptorW($sddl[$name], 1, [ref]$d, [IntPtr]::Zero)) { throw "sddl of $name" }
  if (-not [W.S]::SetFileSecurityW("$src\$name", $what, $d)) { throw "set $name $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" } }
$said = [ordered]@{}
foreach ($name in @($sddl.Keys) + 'folder\below.txt') {
  $need = 0; [W.S]::GetFileSecurityW("$src\$name", $what, $null, 0, [ref]$need) | Out-Null
  $raw = New-Object byte[] $need
  if (-not [W.S]::GetFileSecurityW("$src\$name", $what, $raw, $need, [ref]$need)) { throw "get $name" }
  $pin = [Runtime.InteropServices.GCHandle]::Alloc($raw, 'Pinned'); $s = [IntPtr]::Zero
  if (-not [W.S]::ConvertSecurityDescriptorToStringSecurityDescriptorW($pin.AddrOfPinnedObject(), 1, $what, [ref]$s, [IntPtr]::Zero)) { throw "text $name" }
  $said['/' + $name.Replace('\', '/')] = [Runtime.InteropServices.Marshal]::PtrToStringUni($s); $pin.Free() }
& dism.exe /English /Capture-Image "/ImageFile:$Out\owners.wim" "/CaptureDir:$src" '/Name:owners' /Compress:max | Out-Null
if ($LASTEXITCODE) { throw "dism $LASTEXITCODE" }
[IO.File]::WriteAllText("$Out\wim-owners.json", ($said | ConvertTo-Json))
