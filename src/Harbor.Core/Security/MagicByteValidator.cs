using System.IO;

namespace Harbor.Core.Security;

public sealed record ValidatedFileInfo(string DetectedFormat, string MimeType, string CanonicalExtension, bool IsImage);

public static class MagicByteValidator
{
    public const int MaxAttachmentBytes = 25 * 1024 * 1024; // 25 MB
    public const int MaxRedactorImageBytes = 20 * 1024 * 1024; // 20 MB

    private static readonly byte[] PngMagic = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static readonly byte[] JpegMagic = [0xFF, 0xD8, 0xFF];
    private static readonly byte[] BmpMagic = [0x42, 0x4D];
    private static readonly byte[] RiffMagic = [0x52, 0x49, 0x46, 0x46];
    private static readonly byte[] WebpMagic = [0x57, 0x45, 0x42, 0x50];
    private static readonly byte[] PdfMagic = [0x25, 0x50, 0x44, 0x46, 0x2D];
    private static readonly byte[] PeMagic = [0x4D, 0x5A];
    private static readonly byte[] ElfMagic = [0x7F, 0x45, 0x4C, 0x46];

    private static readonly Dictionary<string, string> AllowedExtensionsToFormat = new(StringComparer.OrdinalIgnoreCase)
    {
        [".png"] = "PNG",
        [".jpg"] = "JPEG",
        [".jpeg"] = "JPEG",
        [".bmp"] = "BMP",
        [".webp"] = "WEBP",
        [".pdf"] = "PDF"
    };

    public static ValidatedFileInfo ValidateAttachment(ReadOnlySpan<byte> content, string fileName, int maxBytes = MaxAttachmentBytes)
    {
        return ValidateCore(content, fileName, allowPdf: true, maxBytes);
    }

    public static ValidatedFileInfo ValidateImage(ReadOnlySpan<byte> content, string fileName, int maxBytes = MaxRedactorImageBytes)
    {
        return ValidateCore(content, fileName, allowPdf: false, maxBytes);
    }

    private static ValidatedFileInfo ValidateCore(ReadOnlySpan<byte> content, string fileName, bool allowPdf, int maxBytes)
    {
        if (content.Length == 0)
        {
            throw new InvalidDataException("File is empty.");
        }

        if (content.Length > maxBytes)
        {
            throw new InvalidDataException($"File exceeds maximum allowed size of {maxBytes / (1024 * 1024)} MB.");
        }

        if (StartsWith(content, PeMagic) || StartsWith(content, ElfMagic))
        {
            throw new InvalidDataException("Executable files are blocked.");
        }

        string ext = Path.GetExtension(fileName ?? string.Empty);
        if (string.IsNullOrEmpty(ext) || !AllowedExtensionsToFormat.TryGetValue(ext, out string? expectedFormat))
        {
            throw new InvalidDataException($"Unsupported file type '{ext}'. Allowed: PNG, JPEG, BMP, WebP{(allowPdf ? ", PDF" : string.Empty)}.");
        }

        ValidatedFileInfo? detected = DetectFormat(content);
        if (detected is null)
        {
            throw new InvalidDataException("File content does not match any allowed binary image or PDF signature.");
        }

        if (!allowPdf && !detected.IsImage)
        {
            throw new InvalidDataException("Only raster images (PNG, JPEG, BMP, WebP) can be opened in the Privacy Redactor.");
        }

        if (!string.Equals(detected.DetectedFormat, expectedFormat, StringComparison.Ordinal))
        {
            throw new InvalidDataException($"File extension '{ext}' does not match detected content signature '{detected.DetectedFormat}'.");
        }

        return detected;
    }

    public static ValidatedFileInfo? DetectFormat(ReadOnlySpan<byte> content)
    {
        if (StartsWith(content, PngMagic))
        {
            return new ValidatedFileInfo("PNG", "image/png", ".png", true);
        }

        if (StartsWith(content, JpegMagic))
        {
            return new ValidatedFileInfo("JPEG", "image/jpeg", ".jpg", true);
        }

        if (StartsWith(content, BmpMagic) && content.Length >= 26)
        {
            return new ValidatedFileInfo("BMP", "image/bmp", ".bmp", true);
        }

        if (content.Length >= 12 && StartsWith(content, RiffMagic) && content.Slice(8, 4).SequenceEqual(WebpMagic))
        {
            return new ValidatedFileInfo("WEBP", "image/webp", ".webp", true);
        }

        if (StartsWith(content, PdfMagic))
        {
            return new ValidatedFileInfo("PDF", "application/pdf", ".pdf", false);
        }

        return null;
    }

    private static bool StartsWith(ReadOnlySpan<byte> data, ReadOnlySpan<byte> prefix) =>
        data.Length >= prefix.Length && data[..prefix.Length].SequenceEqual(prefix);
}
