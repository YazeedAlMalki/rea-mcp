# Builds the read-only disc image that carries a file (or a folder of tools) into the analysis VM.
#
#   -Source <file>      one file, stored as target.bin, volume label REA_TARGET; prints {"sha256": "...", "size": N}
#   -SourceDir <folder> every file under it with its relative path, volume label REA_TOOLS;
#                       prints {"files": [{"path": "...", "sha256": "...", "size": N}, ...]}
#   -Out <iso>          where to write the image; it is never overwritten
#
# rea-mcp copies this file into a private folder, checks its SHA-256 and runs the copy. The server process never opens
# the target: this separate process does. Everything it reads is held open with write access denied, so the bytes that
# are hashed are the bytes that go on the disc. A link or other reparse point (file or folder) is refused. A short or
# partial image is deleted. ASCII only, so no encoding has to be guessed.
[CmdletBinding(DefaultParameterSetName = 'File')]
param(
    [Parameter(ParameterSetName = 'File', Mandatory)][string]$Source,
    [Parameter(ParameterSetName = 'Folder', Mandatory)][string]$SourceDir,
    [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Out) { throw "refusing to overwrite $Out" }

function Assert-NotLink([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "refusing a link or reparse point: $Path" }
}

function Open-Locked([string]$Path) {
    # read access, other readers allowed, nobody may write, rename or delete while it is open
    [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
}

function Get-Sha256Hex([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($Stream) } finally { $sha.Dispose() }
    $Stream.Position = 0
    ($hash | ForEach-Object { $_.ToString('x2') }) -join ''
}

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
$fsi.FreeMediaBlocks = 0            # no size cap

if ($PSCmdlet.ParameterSetName -eq 'File') {
    $full = (Resolve-Path -LiteralPath $Source).Path
    if ($full -ine $Source) { throw "refusing a path that is not already in its resolved form: $Source" }
    # the file and every folder above it: a link or junction anywhere on the way is refused
    $part = $full
    while (-not [string]::IsNullOrEmpty($part)) {
        Assert-NotLink $part
        $part = [IO.Path]::GetDirectoryName($part)
    }
    $lock = Open-Locked $full
    try {
        $hash = Get-Sha256Hex $lock
        $size = $lock.Length
        $fsi.VolumeName = 'REA_TARGET'
        $stream = [DiscIo]::OpenRead($full)
        $fsi.Root.AddFile('target.bin', $stream)
        $res = $fsi.CreateResultImage()
        [DiscIo]::Write($res.ImageStream, $Out)
    } finally {
        $lock.Dispose()
    }
    '{"sha256": "' + $hash + '", "size": ' + $size + '}'
} else {
    $root = (Resolve-Path -LiteralPath $SourceDir).Path.TrimEnd('\')
    Assert-NotLink $root
    $locks = New-Object System.Collections.ArrayList
    $entries = New-Object System.Collections.ArrayList
    try {
        $all = @(Get-ChildItem -LiteralPath $root -Recurse -Force)
        foreach ($item in $all) { Assert-NotLink $item.FullName }
        $files = @($all | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
        if ($files.Count -eq 0) { throw "no files under $SourceDir" }
        foreach ($f in $files) {
            $rel = $f.FullName.Substring($root.Length + 1).Replace('\', '/')
            if ($rel -notmatch '^[\x20-\x7e]+$') { throw "refusing a non-ASCII path: $rel" }
            $handle = Open-Locked $f.FullName
            [void]$locks.Add($handle)
            [void]$entries.Add([ordered]@{ path = $rel; sha256 = (Get-Sha256Hex $handle); size = $handle.Length })
        }
        $fsi.VolumeName = 'REA_TOOLS'
        $fsi.Root.AddTree($root, $false)
        $res = $fsi.CreateResultImage()
        [DiscIo]::Write($res.ImageStream, $Out)
    } finally {
        foreach ($handle in $locks) { $handle.Dispose() }
    }
    ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ files = @($entries) })
}
