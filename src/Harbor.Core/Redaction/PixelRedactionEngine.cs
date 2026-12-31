using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Text.Json.Serialization;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Harbor.Core.Security;

namespace Harbor.Core.Redaction;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RedactionMode
{
    Blackout,
    Pixelate
}

public sealed record RedactionBox(double X, double Y, double Width, double Height, RedactionMode Mode = RedactionMode.Blackout);

public sealed record WatermarkOptions(bool Enabled, string Text, double Opacity = 0.22);

public sealed record RedactionResult(byte[] PngBytes, int Width, int Height, int BoxesApplied, int MetadataChunksBefore, int MetadataChunksAfter);

public static class PixelRedactionEngine
{
    public const int MaxDimension = 10000;
    public const long MaxPixelCount = 64_000_000;
    public const int MaxRedactionBoxes = 250;

    public static (int Width, int Height) GetDimensions(byte[] imageBytes, string fileName)
    {
        MagicByteValidator.ValidateImage(imageBytes, fileName);
        using var ms = new MemoryStream(imageBytes, writable: false);
        BitmapDecoder decoder = BitmapDecoder.Create(ms, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnLoad);
        BitmapFrame frame = decoder.Frames[0];
        ValidateBounds(frame.PixelWidth, frame.PixelHeight);
        return (frame.PixelWidth, frame.PixelHeight);
    }

    public static RedactionResult ApplyRedactionsAndStripMetadata(
        byte[] inputBytes,
        string fileName,
        IReadOnlyList<RedactionBox> boxes,
        WatermarkOptions? watermark = null)
    {
        ArgumentNullException.ThrowIfNull(boxes);
        if (boxes.Count > MaxRedactionBoxes)
        {
            throw new ArgumentException($"Maximum of {MaxRedactionBoxes} redaction regions exceeded.");
        }

        foreach (RedactionBox b in boxes)
        {
            if (!double.IsFinite(b.X) || !double.IsFinite(b.Y) || !double.IsFinite(b.Width) || !double.IsFinite(b.Height))
            {
                throw new ArgumentException("Redaction coordinates must be finite numbers.");
            }
        }

        ValidatedFileInfo validated = MagicByteValidator.ValidateImage(inputBytes, fileName);
        ImageMetadataReport beforeReport = ImageMetadataInspector.Inspect(inputBytes, validated.DetectedFormat);

        using var ms = new MemoryStream(inputBytes, writable: false);
        BitmapDecoder decoder = BitmapDecoder.Create(ms, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnLoad);
        BitmapFrame frame = decoder.Frames[0];
        int width = frame.PixelWidth;
        int height = frame.PixelHeight;
        ValidateBounds(width, height);

        var formatted = new FormatConvertedBitmap(frame, PixelFormats.Bgra32, null, 0);
        int stride = width * 4;
        byte[] pixels = new byte[height * stride];
        formatted.CopyPixels(pixels, stride, 0);

        int applied = 0;
        foreach (RedactionBox box in boxes)
        {
            int x0 = Math.Clamp((int)Math.Floor(box.X), 0, width);
            int y0 = Math.Clamp((int)Math.Floor(box.Y), 0, height);
            int x1 = Math.Clamp((int)Math.Ceiling(box.X + box.Width), 0, width);
            int y1 = Math.Clamp((int)Math.Ceiling(box.Y + box.Height), 0, height);

            if (x1 <= x0 || y1 <= y0)
            {
                continue;
            }

            if (box.Mode == RedactionMode.Pixelate)
            {
                ApplyMosaic(pixels, width, height, stride, x0, y0, x1, y1);
            }
            else
            {
                ApplyBlackout(pixels, stride, x0, y0, x1, y1);
            }

            applied++;
        }

        if (watermark is { Enabled: true } && !string.IsNullOrWhiteSpace(watermark.Text))
        {
            ApplyDiagonalWatermark(pixels, width, height, stride, watermark.Text.Trim(), Math.Clamp(watermark.Opacity, 0.06, 0.60));
        }

        // Rebuild a brand-new BitmapSource with ZERO metadata attached.
        BitmapSource cleanBitmap = BitmapSource.Create(width, height, 96, 96, PixelFormats.Bgra32, null, pixels, stride);
        cleanBitmap.Freeze();

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(cleanBitmap));
        using var outMs = new MemoryStream();
        encoder.Save(outMs);
        byte[] outputBytes = outMs.ToArray();

        ImageMetadataReport afterReport = ImageMetadataInspector.Inspect(outputBytes, "PNG");
        return new RedactionResult(outputBytes, width, height, applied, beforeReport.Findings.Count, afterReport.Findings.Count);
    }

    private static void ValidateBounds(int width, int height)
    {
        if (width <= 0 || height <= 0 || width > MaxDimension || height > MaxDimension || (long)width * height > MaxPixelCount)
        {
            throw new InvalidDataException($"Image dimensions ({width}x{height}) exceed safety bounds.");
        }
    }

    private static void ApplyBlackout(byte[] pixels, int stride, int x0, int y0, int x1, int y1)
    {
        // Solid opaque #0B0B0D — completely overwrites original pixels.
        for (int y = y0; y < y1; y++)
        {
            int row = y * stride;
            for (int x = x0; x < x1; x++)
            {
                int idx = row + (x * 4);
                pixels[idx] = 0x0D;     // B
                pixels[idx + 1] = 0x0B; // G
                pixels[idx + 2] = 0x0B; // R
                pixels[idx + 3] = 0xFF; // A
            }
        }
    }

    private static void ApplyMosaic(byte[] pixels, int width, int height, int stride, int x0, int y0, int x1, int y1)
    {
        int blockSize = Math.Clamp(Math.Min(width, height) / 42, 12, 32);

        for (int by = y0; by < y1; by += blockSize)
        {
            int maxY = Math.Min(by + blockSize, y1);
            for (int bx = x0; bx < x1; bx += blockSize)
            {
                int maxX = Math.Min(bx + blockSize, x1);
                long sumB = 0, sumG = 0, sumR = 0, count = 0;

                for (int y = by; y < maxY; y++)
                {
                    int row = y * stride;
                    for (int x = bx; x < maxX; x++)
                    {
                        int idx = row + (x * 4);
                        sumB += pixels[idx];
                        sumG += pixels[idx + 1];
                        sumR += pixels[idx + 2];
                        count++;
                    }
                }

                if (count == 0) continue;
                byte avgB = (byte)(sumB / count);
                byte avgG = (byte)(sumG / count);
                byte avgR = (byte)(sumR / count);

                for (int y = by; y < maxY; y++)
                {
                    int row = y * stride;
                    for (int x = bx; x < maxX; x++)
                    {
                        int idx = row + (x * 4);
                        pixels[idx] = avgB;
                        pixels[idx + 1] = avgG;
                        pixels[idx + 2] = avgR;
                        pixels[idx + 3] = 0xFF;
                    }
                }
            }
        }
    }

    private static void ApplyDiagonalWatermark(byte[] pixels, int width, int height, int stride, string text, double opacity)
    {
        string upper = text.ToUpperInvariant();
        if (upper.Length > 48)
        {
            upper = upper[..48];
        }

        int scale = Math.Clamp(Math.Min(width, height) / 220, 2, 5);
        int charWidth = 6 * scale;
        int charHeight = 7 * scale;
        int textWidth = upper.Length * charWidth;
        int gapX = textWidth + (charWidth * 6);
        int gapY = charHeight * 7;

        double angle = -28.0 * Math.PI / 180.0;
        double cos = Math.Cos(angle);
        double sin = Math.Sin(angle);

        // Blend dark/teal translucent text directly in rotated space
        double alpha = opacity;
        double inv = 1.0 - alpha;
        const double wmB = 84.0, wmG = 92.0, wmR = 15.0; // Harbor Deep Teal #0F5C54

        for (int y = 0; y < height; y++)
        {
            int row = y * stride;
            double dy = y - height * 0.5;
            for (int x = 0; x < width; x++)
            {
                double dx = x - width * 0.5;
                double rx = dx * cos - dy * sin;
                double ry = dx * sin + dy * cos;

                int tileX = Mod((int)Math.Round(rx), gapX);
                int tileY = Mod((int)Math.Round(ry), gapY);

                // Shift alternate rows for professional diagonal pattern
                int rowIndex = (int)Math.Floor(ry / gapY);
                if ((rowIndex & 1) != 0)
                {
                    tileX = Mod(tileX + gapX / 2, gapX);
                }

                if (tileX >= textWidth || tileY >= charHeight)
                {
                    continue;
                }

                int charIdx = tileX / charWidth;
                int localX = (tileX % charWidth) / scale;
                int localY = tileY / scale;
                if (localX >= 5 || localY >= 7)
                {
                    continue;
                }

                if (IsFontPixelSet(upper[charIdx], localX, localY))
                {
                    int idx = row + (x * 4);
                    // Pick high-contrast stroke based on underlying luminance
                    double lum = 0.114 * pixels[idx] + 0.587 * pixels[idx + 1] + 0.299 * pixels[idx + 2];
                    double r = lum < 96 ? 245.0 : wmR;
                    double g = lum < 96 ? 244.0 : wmG;
                    double b = lum < 96 ? 239.0 : wmB;
                    pixels[idx] = (byte)Math.Clamp(pixels[idx] * inv + b * alpha, 0, 255);
                    pixels[idx + 1] = (byte)Math.Clamp(pixels[idx + 1] * inv + g * alpha, 0, 255);
                    pixels[idx + 2] = (byte)Math.Clamp(pixels[idx + 2] * inv + r * alpha, 0, 255);
                }
            }
        }
    }

    public static byte[] GenerateSampleReceiptPngWithMetadata()
    {
        const int width = 960;
        const int height = 600;
        const int stride = width * 4;
        byte[] pixels = new byte[height * stride];

        // Warm off-white background #F4F2EE
        FillRect(pixels, width, height, stride, 0, 0, width, height, 0xF4, 0xF2, 0xEE);
        // Subtle card shadow border
        FillRect(pixels, width, height, stride, 54, 48, 906, 558, 0xDC, 0xD8, 0xD0);
        // White card surface
        FillRect(pixels, width, height, stride, 48, 42, 900, 552, 0xFF, 0xFF, 0xFF);
        // Top header bar (Harbor Deep Teal #0F5C54)
        FillRect(pixels, width, height, stride, 48, 42, 900, 128, 0x0F, 0x5C, 0x54);

        // Header text
        DrawText(pixels, width, height, stride, 82, 66, "SAMPLE VERIFICATION RECEIPT", 3, 0xFF, 0xFF, 0xFF);
        DrawText(pixels, width, height, stride, 82, 98, "DEMO DOCUMENT - SAFE TO REDACT", 2, 0xC8, 0xE6, 0xE2);

        // Photo placeholder on left
        FillRect(pixels, width, height, stride, 82, 162, 260, 382, 0xE6, 0xE3, 0xDC);
        FillRect(pixels, width, height, stride, 146, 200, 196, 252, 0xB8, 0xB3, 0xA8);
        FillRect(pixels, width, height, stride, 114, 266, 228, 356, 0xB8, 0xB3, 0xA8);
        DrawText(pixels, width, height, stride, 108, 362, "DEMO PHOTO", 2, 0x6E, 0x6B, 0x65);

        // Sensitive fields (clear targets for redaction boxes)
        DrawText(pixels, width, height, stride, 304, 164, "HOLDER NAME", 2, 0x71, 0x71, 0x7A);
        DrawText(pixels, width, height, stride, 304, 186, "ALEX SAMPLE", 3, 0x18, 0x18, 0x1B);

        DrawText(pixels, width, height, stride, 304, 232, "DOCUMENT ID (REDACT THIS)", 2, 0xB4, 0x53, 0x09);
        FillRect(pixels, width, height, stride, 304, 252, 858, 294, 0xFE, 0xF3, 0xC7);
        DrawText(pixels, width, height, stride, 318, 264, "ID  X49-281-736-SAMPLE", 3, 0x18, 0x18, 0x1B);

        DrawText(pixels, width, height, stride, 304, 316, "PAYMENT CARD (REDACT THIS)", 2, 0xB4, 0x53, 0x09);
        FillRect(pixels, width, height, stride, 304, 336, 858, 378, 0xFE, 0xF3, 0xC7);
        DrawText(pixels, width, height, stride, 318, 348, "4532  8901  0042  4821", 3, 0x18, 0x18, 0x1B);

        DrawText(pixels, width, height, stride, 82, 412, "HOME ADDRESS", 2, 0x71, 0x71, 0x7A);
        DrawText(pixels, width, height, stride, 82, 434, "742 EVERGREEN DEMO LANE  SUITE 4B", 2, 0x27, 0x27, 0x2A);

        // Synthetic barcode / MRZ strip at bottom
        FillRect(pixels, width, height, stride, 82, 474, 858, 526, 0xF2, 0xF0, 0xEC);
        DrawText(pixels, width, height, stride, 98, 492, "P<DMOALEX<<SAMPLE<<<<<<<<<<<<<<49281736<", 2, 0x18, 0x18, 0x1B);

        // Subtle divider lines
        FillRect(pixels, width, height, stride, 82, 398, 858, 400, 0xE5, 0xE2, 0xDC);
        FillRect(pixels, width, height, stride, 304, 218, 858, 220, 0xEF, 0xED, 0xE8);

        BitmapSource bitmap = BitmapSource.Create(width, height, 96, 96, PixelFormats.Bgra32, null, pixels, stride);
        bitmap.Freeze();
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var ms = new MemoryStream();
        encoder.Save(ms);
        byte[] rawPng = ms.ToArray();

        // Inject synthetic tEXt chunks (with valid CRC-32) before IEND so EXIF/metadata inspector shows real detections!
        byte[] withMeta = InjectPngTextChunk(rawPng, "Author", "Sample Camera User");
        withMeta = InjectPngTextChunk(withMeta, "CameraModel", "DemoPhone Pro 16");
        withMeta = InjectPngTextChunk(withMeta, "GPSLocation", "23.8103 N, 90.4125 E (Synthetic)");
        withMeta = InjectPngTextChunk(withMeta, "Software", "SampleOS Photo Capture v4.2");
        return withMeta;
    }

    public static byte[] InjectPngTextChunk(byte[] pngBytes, string keyword, string text)
    {
        // Insert just before the final 12-byte IEND chunk
        int iendPos = pngBytes.Length - 12;
        if (iendPos < 8 || Encoding.ASCII.GetString(pngBytes, iendPos + 4, 4) != "IEND")
        {
            return pngBytes;
        }

        byte[] typeBytes = Encoding.ASCII.GetBytes("tEXt");
        byte[] keyBytes = Encoding.Latin1.GetBytes(keyword);
        byte[] valBytes = Encoding.Latin1.GetBytes(text);
        byte[] payload = new byte[keyBytes.Length + 1 + valBytes.Length];
        keyBytes.CopyTo(payload, 0);
        payload[keyBytes.Length] = 0;
        valBytes.CopyTo(payload, keyBytes.Length + 1);

        uint crc = ComputeCrc32(typeBytes, payload);
        byte[] chunk = new byte[4 + 4 + payload.Length + 4];
        BinaryPrimitives.WriteUInt32BigEndian(chunk.AsSpan(0, 4), (uint)payload.Length);
        typeBytes.CopyTo(chunk, 4);
        payload.CopyTo(chunk, 8);
        BinaryPrimitives.WriteUInt32BigEndian(chunk.AsSpan(8 + payload.Length, 4), crc);

        byte[] result = new byte[pngBytes.Length + chunk.Length];
        Buffer.BlockCopy(pngBytes, 0, result, 0, iendPos);
        Buffer.BlockCopy(chunk, 0, result, iendPos, chunk.Length);
        Buffer.BlockCopy(pngBytes, iendPos, result, iendPos + chunk.Length, 12);
        return result;
    }

    private static uint ComputeCrc32(byte[] type, byte[] payload)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte b in type) crc = UpdateCrc(crc, b);
        foreach (byte b in payload) crc = UpdateCrc(crc, b);
        return crc ^ 0xFFFFFFFF;
    }

    private static uint UpdateCrc(uint crc, byte b)
    {
        crc ^= b;
        for (int i = 0; i < 8; i++)
        {
            crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
        }
        return crc;
    }

    private static void FillRect(byte[] pixels, int width, int height, int stride, int x0, int y0, int x1, int y1, byte r, byte g, byte b)
    {
        x0 = Math.Clamp(x0, 0, width);
        y0 = Math.Clamp(y0, 0, height);
        x1 = Math.Clamp(x1, 0, width);
        y1 = Math.Clamp(y1, 0, height);
        for (int y = y0; y < y1; y++)
        {
            int row = y * stride;
            for (int x = x0; x < x1; x++)
            {
                int idx = row + x * 4;
                pixels[idx] = b;
                pixels[idx + 1] = g;
                pixels[idx + 2] = r;
                pixels[idx + 3] = 0xFF;
            }
        }
    }

    private static void DrawText(byte[] pixels, int width, int height, int stride, int startX, int startY, string text, int scale, byte r, byte g, byte b)
    {
        int cursorX = startX;
        foreach (char c in text.ToUpperInvariant())
        {
            for (int ly = 0; ly < 7; ly++)
            {
                for (int lx = 0; lx < 5; lx++)
                {
                    if (!IsFontPixelSet(c, lx, ly)) continue;
                    FillRect(pixels, width, height, stride,
                        cursorX + lx * scale, startY + ly * scale,
                        cursorX + (lx + 1) * scale, startY + (ly + 1) * scale,
                        r, g, b);
                }
            }
            cursorX += 6 * scale;
        }
    }

    private static int Mod(int value, int modulus)
    {
        int r = value % modulus;
        return r < 0 ? r + modulus : r;
    }

    private static bool IsFontPixelSet(char c, int x, int y)
    {
        if (!Font5x7.TryGetValue(c, out byte[]? rows))
        {
            return false;
        }

        return (rows[y] & (1 << (4 - x))) != 0;
    }

    private static readonly Dictionary<char, byte[]> Font5x7 = new()
    {
        ['A'] = [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        ['B'] = [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        ['C'] = [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        ['D'] = [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        ['E'] = [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        ['F'] = [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        ['G'] = [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        ['H'] = [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        ['I'] = [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        ['J'] = [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        ['K'] = [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        ['L'] = [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        ['M'] = [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        ['N'] = [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        ['O'] = [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        ['P'] = [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        ['Q'] = [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        ['R'] = [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        ['S'] = [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        ['T'] = [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        ['U'] = [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        ['V'] = [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        ['W'] = [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        ['X'] = [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        ['Y'] = [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        ['Z'] = [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        ['0'] = [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        ['1'] = [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        ['2'] = [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        ['3'] = [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        ['4'] = [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        ['5'] = [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        ['6'] = [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        ['7'] = [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        ['8'] = [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        ['9'] = [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        ['-'] = [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        ['—'] = [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        ['·'] = [0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00],
        ['('] = [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        [')'] = [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        ['<'] = [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
        ['>'] = [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
        [':'] = [0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00],
        ['.'] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x04],
        ['/'] = [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        [' '] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    };
}
