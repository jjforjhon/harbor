using System.Buffers.Binary;
using System.Text;

namespace Harbor.Core.Redaction;

public sealed record MetadataFinding(string Category, string Label, string Preview, string Severity);

public sealed record ImageMetadataReport(
    string Format,
    bool HasSensitiveMetadata,
    IReadOnlyList<MetadataFinding> Findings);

public static class ImageMetadataInspector
{
    private const int MaxChunkIterations = 4096;

    public static ImageMetadataReport Inspect(ReadOnlySpan<byte> data, string format)
    {
        var findings = new List<MetadataFinding>();
        switch (format.ToUpperInvariant())
        {
            case "PNG":
                InspectPng(data, findings);
                break;
            case "JPEG":
                InspectJpeg(data, findings);
                break;
            case "WEBP":
                InspectWebp(data, findings);
                break;
        }

        bool hasSensitive = findings.Count > 0;
        return new ImageMetadataReport(format.ToUpperInvariant(), hasSensitive, findings);
    }

    private static void InspectPng(ReadOnlySpan<byte> data, List<MetadataFinding> findings)
    {
        // PNG signature is 8 bytes
        int pos = 8;
        int iterations = 0;
        while (pos + 12 <= data.Length && iterations++ < MaxChunkIterations)
        {
            uint len = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos, 4));
            if (len > int.MaxValue || (long)pos + 12L + len > data.Length)
            {
                break;
            }

            string chunkType = Encoding.ASCII.GetString(data.Slice(pos + 4, 4));
            ReadOnlySpan<byte> payload = data.Slice(pos + 8, (int)len);

            switch (chunkType)
            {
                case "eXIf":
                    findings.Add(new MetadataFinding("EXIF", "Embedded EXIF Block", $"{len} bytes of camera/device data", "high"));
                    if (ContainsAscii(payload, "GPS") || HasGpsIfdTag(payload))
                    {
                        findings.Add(new MetadataFinding("GPS", "GPS Location Tag", "Geographic coordinates may be present", "high"));
                    }
                    break;
                case "tEXt":
                {
                    var (key, val) = ParsePngTextChunk(payload);
                    string sev = IsSensitiveKey(key) ? "high" : "medium";
                    findings.Add(new MetadataFinding("TEXT", $"PNG Text: {key}", Truncate(val, 64), sev));
                    break;
                }
                case "iTXt":
                {
                    int nullIdx = payload.IndexOf((byte)0);
                    string key = nullIdx > 0 ? Encoding.Latin1.GetString(payload[..nullIdx]) : "iTXt";
                    findings.Add(new MetadataFinding("XMP/TEXT", $"PNG Intl Text: {key}", $"{len} bytes embedded metadata", IsSensitiveKey(key) ? "high" : "medium"));
                    break;
                }
                case "zTXt":
                {
                    int nullIdx = payload.IndexOf((byte)0);
                    string key = nullIdx > 0 ? Encoding.Latin1.GetString(payload[..nullIdx]) : "zTXt";
                    findings.Add(new MetadataFinding("TEXT", $"Compressed Text: {key}", $"{len} bytes compressed metadata", "medium"));
                    break;
                }
                case "tIME":
                    findings.Add(new MetadataFinding("TIMESTAMP", "File Modification Timestamp", "Embedded PNG tIME chunk", "low"));
                    break;
                case "IEND":
                    return;
            }

            pos += 12 + (int)len;
        }
    }

    private static void InspectJpeg(ReadOnlySpan<byte> data, List<MetadataFinding> findings)
    {
        if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8)
        {
            return;
        }

        int pos = 2;
        int iterations = 0;
        while (pos + 4 <= data.Length && iterations++ < MaxChunkIterations)
        {
            if (data[pos] != 0xFF)
            {
                break;
            }

            byte marker = data[pos + 1];
            pos += 2;

            if (marker == 0xDA || marker == 0xD9) // SOS or EOI
            {
                break;
            }

            if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD7))
            {
                continue;
            }

            if (pos + 2 > data.Length)
            {
                break;
            }

            ushort segLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
            if (segLen < 2 || pos + segLen > data.Length)
            {
                break;
            }

            ReadOnlySpan<byte> payload = data.Slice(pos + 2, segLen - 2);
            if (marker == 0xE1) // APP1
            {
                if (payload.Length >= 6 && Encoding.ASCII.GetString(payload[..4]) == "Exif")
                {
                    findings.Add(new MetadataFinding("EXIF", "JPEG EXIF Header (APP1)", $"{payload.Length} bytes of camera/lens/date tags", "high"));
                    if (payload.Length > 6 && HasGpsIfdTag(payload[6..]))
                    {
                        findings.Add(new MetadataFinding("GPS", "GPS IFD Detected", "Likely contains latitude/longitude coordinates", "high"));
                    }
                }
                else if (ContainsAscii(payload, "http://ns.adobe.com/xap"))
                {
                    findings.Add(new MetadataFinding("XMP", "Adobe XMP Metadata", $"{payload.Length} bytes editing/history XML", "medium"));
                }
            }
            else if (marker == 0xED) // APP13 IPTC/Photoshop
            {
                findings.Add(new MetadataFinding("IPTC", "IPTC / Photoshop Metadata", $"{payload.Length} bytes author/caption fields", "medium"));
            }
            else if (marker == 0xFE) // COM
            {
                string preview = Truncate(Encoding.UTF8.GetString(payload), 64);
                findings.Add(new MetadataFinding("COMMENT", "JPEG Comment Block", preview, "medium"));
            }

            pos += segLen;
        }
    }

    private static void InspectWebp(ReadOnlySpan<byte> data, List<MetadataFinding> findings)
    {
        if (data.Length < 12)
        {
            return;
        }

        int pos = 12;
        int iterations = 0;
        while (pos + 8 <= data.Length && iterations++ < MaxChunkIterations)
        {
            string chunkId = Encoding.ASCII.GetString(data.Slice(pos, 4));
            uint len = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 4, 4));
            if (len > int.MaxValue || (long)pos + 8L + len > data.Length)
            {
                break;
            }

            if (chunkId == "EXIF")
            {
                findings.Add(new MetadataFinding("EXIF", "WebP EXIF Chunk", $"{len} bytes of device metadata", "high"));
                ReadOnlySpan<byte> payload = data.Slice(pos + 8, (int)len);
                if (HasGpsIfdTag(payload))
                {
                    findings.Add(new MetadataFinding("GPS", "GPS IFD Detected", "Geographic location coordinates detected", "high"));
                }
            }
            else if (chunkId == "XMP ")
            {
                findings.Add(new MetadataFinding("XMP", "WebP XMP Metadata", $"{len} bytes editing metadata", "medium"));
            }

            pos += 8 + (int)len + (int)(len & 1);
        }
    }

    private static bool HasGpsIfdTag(ReadOnlySpan<byte> tiff)
    {
        if (tiff.Length < 16)
        {
            return false;
        }

        bool littleEndian = tiff[0] == (byte)'I' && tiff[1] == (byte)'I';
        bool bigEndian = tiff[0] == (byte)'M' && tiff[1] == (byte)'M';
        if (!littleEndian && !bigEndian)
        {
            return false;
        }

        static ushort ReadU16(ReadOnlySpan<byte> buf, int off, bool le) => le
            ? BinaryPrimitives.ReadUInt16LittleEndian(buf.Slice(off, 2))
            : BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(off, 2));

        static uint ReadU32(ReadOnlySpan<byte> buf, int off, bool le) => le
            ? BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(off, 4))
            : BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(off, 4));

        uint ifdOffset = ReadU32(tiff, 4, littleEndian);
        if (ifdOffset + 2 > tiff.Length)
        {
            return false;
        }

        ushort entryCount = Math.Min(ReadU16(tiff, (int)ifdOffset, littleEndian), (ushort)256);
        int entryPos = (int)ifdOffset + 2;
        for (int i = 0; i < entryCount && entryPos + 12 <= tiff.Length; i++, entryPos += 12)
        {
            ushort tag = ReadU16(tiff, entryPos, littleEndian);
            if (tag == 0x8825) // GPSInfoIFDPointer
            {
                return true;
            }
        }

        return false;
    }

    private static (string Key, string Value) ParsePngTextChunk(ReadOnlySpan<byte> payload)
    {
        int nullIdx = payload.IndexOf((byte)0);
        if (nullIdx < 0)
        {
            return ("Text", Truncate(Encoding.Latin1.GetString(payload), 64));
        }

        string key = Encoding.Latin1.GetString(payload[..nullIdx]);
        string val = nullIdx + 1 < payload.Length
            ? Encoding.Latin1.GetString(payload[(nullIdx + 1)..])
            : string.Empty;
        return (key, val);
    }

    private static bool IsSensitiveKey(string key) =>
        key.Contains("GPS", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("Author", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("Location", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("Camera", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("Device", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("Serial", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("Owner", StringComparison.OrdinalIgnoreCase);

    private static bool ContainsAscii(ReadOnlySpan<byte> data, string needle)
    {
        if (data.Length < needle.Length) return false;
        byte[] needleBytes = Encoding.ASCII.GetBytes(needle);
        return data.IndexOf(needleBytes) >= 0;
    }

    private static string Truncate(string input, int maxLen)
    {
        string clean = new string(input.Select(c => c < 0x20 ? ' ' : c).ToArray()).Trim();
        return clean.Length <= maxLen ? clean : clean[..maxLen] + "...";
    }
}
