# SPDX-License-Identifier: GPL-3.0-or-later
# Reads what a .NET single-file program contains, without running it.
# Must stay compatible with Windows PowerShell 5.1.

function Test-NativeImage {
    # True for a Windows program or library without a .NET (CLR) header.
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 64 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) { return $false }
    $pe = [System.BitConverter]::ToInt32($Bytes, 0x3C)
    if ($pe -lt 0 -or $pe + 26 -gt $Bytes.Length) { return $false }
    $optional = $pe + 24
    $directories = $optional + 96
    if ([System.BitConverter]::ToUInt16($Bytes, $optional) -eq 0x20B) { $directories = $optional + 112 }
    $clr = $directories + (14 * 8)
    if ($clr + 4 -gt $Bytes.Length) { return $true }
    return [System.BitConverter]::ToUInt32($Bytes, $clr) -eq 0
}

function Read-SingleFileBundle {
    # Returns the packed files of a single-file program, or $null for any other file.
    param([Parameter(Mandatory = $true)][string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    # SHA-256 of ".net core bundle"; the eight bytes before it hold the header position.
    $hex = "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae"
    $signature = New-Object byte[] 32
    for ($i = 0; $i -lt 32; $i++) { $signature[$i] = [System.Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $haystack = $latin1.GetString($bytes)
    $needle = $latin1.GetString($signature)
    $header = -1L
    $searchFrom = 0
    while ($searchFrom -le ($bytes.Length - 32)) {
        $at = $haystack.IndexOf($needle, $searchFrom, [System.StringComparison]::Ordinal)
        if ($at -lt 0) { break }
        if ($at -ge 8) {
            $candidate = [System.BitConverter]::ToInt64($bytes, $at - 8)
            if ($candidate -gt 0 -and $candidate -le ($bytes.Length - 12)) {
                $candMajor = [System.BitConverter]::ToUInt32($bytes, [int]$candidate)
                $candMinor = [System.BitConverter]::ToUInt32($bytes, [int]$candidate + 4)
                $candCount = [System.BitConverter]::ToInt32($bytes, [int]$candidate + 8)
                if ($candMajor -ge 1 -and $candMajor -le 10 -and $candMinor -eq 0 -and $candCount -gt 0) {
                    $header = $candidate
                    break
                }
            }
        }
        $searchFrom = $at + 1
    }
    if ($header -le 0) { return $null }

    $stream = New-Object System.IO.MemoryStream(, $bytes)
    $reader = New-Object System.IO.BinaryReader($stream)
    try {
        $stream.Position = $header
        $major = $reader.ReadUInt32()
        [void]$reader.ReadUInt32()
        $count = $reader.ReadInt32()
        [void]$reader.ReadString()
        if ($major -ge 2) {
            for ($i = 0; $i -lt 5; $i++) { [void]$reader.ReadInt64() }
        }

        $entries = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $count; $i++) {
            $offset = $reader.ReadInt64()
            $size = $reader.ReadInt64()
            $compressed = 0L
            if ($major -ge 6) { $compressed = $reader.ReadInt64() }
            $type = $reader.ReadByte()
            $entryPath = $reader.ReadString()
            $payloadLen = if ($compressed -gt 0) { $compressed } else { $size }
            if ($offset -lt 0 -or $size -lt 0 -or $compressed -lt 0 -or ($offset + $payloadLen) -gt $bytes.LongLength) {
                throw "Bundle entry '$entryPath' has out-of-bounds offset/size ($offset + $payloadLen > $($bytes.LongLength))."
            }
            $entries.Add([pscustomobject]@{
                    Offset = $offset; Size = $size; Compressed = $compressed; Type = $type; Path = $entryPath
                })
        }
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }

    return [pscustomobject]@{ Bytes = $bytes; Entries = $entries }
}

function Get-BundleEntryBytes {
    param([Parameter(Mandatory = $true)]$Bundle, [Parameter(Mandatory = $true)]$Entry)

    $payloadLen = if ($Entry.Compressed -gt 0) { [long]$Entry.Compressed } else { [long]$Entry.Size }
    if ($Entry.Offset -lt 0 -or $Entry.Size -lt 0 -or $Entry.Compressed -lt 0 -or ($Entry.Offset + $payloadLen) -gt $Bundle.Bytes.LongLength) {
        throw "Bundle entry '$($Entry.Path)' is out of bounds."
    }

    if ($Entry.Compressed -eq 0) {
        $raw = New-Object byte[] $Entry.Size
        [System.Array]::Copy($Bundle.Bytes, $Entry.Offset, $raw, 0, $Entry.Size)
        return , $raw
    }

    $source = New-Object System.IO.MemoryStream($Bundle.Bytes, [int]$Entry.Offset, [int]$Entry.Compressed)
    $inflate = New-Object System.IO.Compression.DeflateStream($source, [System.IO.Compression.CompressionMode]::Decompress)
    $target = New-Object System.IO.MemoryStream
    try {
        $inflate.CopyTo($target)
        return , $target.ToArray()
    }
    finally {
        $inflate.Dispose()
        $source.Dispose()
        $target.Dispose()
    }
}
