param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Out) { throw "refusing to overwrite $Out" }
$hash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash.ToLowerInvariant()
$size = (Get-Item -LiteralPath $Source).Length

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class DiscIo {
    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    static extern void SHCreateStreamOnFileEx(string file, uint mode, uint attrs, bool create, IntPtr template, out IStream stream);
    // STGM_READ (0) | STGM_SHARE_DENY_WRITE (0x20): open the source read-only
    public static IStream OpenRead(string path) { IStream s; SHCreateStreamOnFileEx(path, 0x20, 0, false, IntPtr.Zero, out s); return s; }
    public static void Write(object comStream, string path) {
        IStream s = (IStream)comStream;
        System.Runtime.InteropServices.ComTypes.STATSTG st; s.Stat(out st, 1);
        long remaining = st.cbSize;
        byte[] buf = new byte[1 << 20];
        IntPtr got = Marshal.AllocHGlobal(4);
        bool complete = false;
        try {
            using (FileStream fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write)) {
                while (remaining > 0) {
                    s.Read(buf, (int)Math.Min(buf.Length, remaining), got);
                    int n = Marshal.ReadInt32(got);
                    if (n <= 0) throw new IOException("the image stream ended " + remaining + " bytes early");
                    fs.Write(buf, 0, n); remaining -= n;
                }
            }
            complete = true;
        } finally {
            Marshal.FreeHGlobal(got);
            // never leave a short or half-written image behind
            if (!complete && File.Exists(path)) File.Delete(path);
        }
    }
}
'@

$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 3        # ISO9660 + Joliet
$fsi.VolumeName = 'REA_TARGET'
$fsi.FreeMediaBlocks = 0            # no size cap
$stream = [DiscIo]::OpenRead($Source)
$fsi.Root.AddFile('target.bin', $stream)
$res = $fsi.CreateResultImage()
[DiscIo]::Write($res.ImageStream, $Out)
'{"sha256": "' + $hash + '", "size": ' + $size + '}'
