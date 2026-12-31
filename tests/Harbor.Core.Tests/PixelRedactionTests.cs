using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Harbor.Core.Redaction;
using Xunit;

namespace Harbor.Core.Tests;

public class PixelRedactionTests
{
    [Fact]
    public void SampleReceiptPng_HasSyntheticMetadata_AndExportStripsAllMetadata()
    {
        byte[] sample = PixelRedactionEngine.GenerateSampleReceiptPngWithMetadata();
        ImageMetadataReport before = ImageMetadataInspector.Inspect(sample, "PNG");

        Assert.True(before.HasSensitiveMetadata);
        Assert.True(before.Findings.Count >= 4);

        var boxes = new List<RedactionBox>
        {
            new(304, 252, 554, 42, RedactionMode.Blackout),
            new(304, 336, 554, 42, RedactionMode.Pixelate)
        };
        var wm = new WatermarkOptions(true, "FOR VERIFICATION ONLY", 0.22);

        RedactionResult result = PixelRedactionEngine.ApplyRedactionsAndStripMetadata(
            sample,
            "sample-verification-receipt.png",
            boxes,
            wm);

        Assert.Equal(2, result.BoxesApplied);
        Assert.True(result.MetadataChunksBefore >= 4);
        Assert.Equal(0, result.MetadataChunksAfter);

        ImageMetadataReport after = ImageMetadataInspector.Inspect(result.PngBytes, "PNG");
        Assert.False(after.HasSensitiveMetadata);
        Assert.Empty(after.Findings);

        // Verify blackout pixels inside (330, 270) are overwritten cleanly to dark blackout color (or watermark blend)
        using var ms = new MemoryStream(result.PngBytes);
        var decoder = BitmapDecoder.Create(ms, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnLoad);
        var converted = new FormatConvertedBitmap(decoder.Frames[0], PixelFormats.Bgra32, null, 0);
        int stride = converted.PixelWidth * 4;
        byte[] px = new byte[converted.PixelHeight * stride];
        converted.CopyPixels(px, stride, 0);

        // Check without watermark so exact #0B0B0D blackout bytes are asserted
        RedactionResult pureBlackout = PixelRedactionEngine.ApplyRedactionsAndStripMetadata(
            sample,
            "sample-verification-receipt.png",
            [new RedactionBox(304, 252, 200, 40, RedactionMode.Blackout)],
            new WatermarkOptions(false, string.Empty));

        using var ms2 = new MemoryStream(pureBlackout.PngBytes);
        var dec2 = BitmapDecoder.Create(ms2, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnLoad);
        var conv2 = new FormatConvertedBitmap(dec2.Frames[0], PixelFormats.Bgra32, null, 0);
        byte[] px2 = new byte[conv2.PixelHeight * conv2.PixelWidth * 4];
        conv2.CopyPixels(px2, conv2.PixelWidth * 4, 0);

        int idx = (270 * conv2.PixelWidth + 350) * 4;
        Assert.Equal(0x0D, px2[idx]);     // B
        Assert.Equal(0x0B, px2[idx + 1]); // G
        Assert.Equal(0x0B, px2[idx + 2]); // R
        Assert.Equal(0xFF, px2[idx + 3]); // A
    }

    [Fact]
    public void RedactorValidation_RejectsNanInfiniteAndExcessiveBoxes()
    {
        byte[] sample = PixelRedactionEngine.GenerateSampleReceiptPngWithMetadata();

        Assert.Throws<ArgumentException>(() =>
            PixelRedactionEngine.ApplyRedactionsAndStripMetadata(
                sample, "sample.png", [new RedactionBox(double.NaN, 10, 50, 50)]));

        Assert.Throws<ArgumentException>(() =>
            PixelRedactionEngine.ApplyRedactionsAndStripMetadata(
                sample, "sample.png", [new RedactionBox(10, double.PositiveInfinity, 50, 50)]));

        var tooMany = Enumerable.Range(0, PixelRedactionEngine.MaxRedactionBoxes + 1)
            .Select(_ => new RedactionBox(10, 10, 20, 20))
            .ToList();

        Assert.Throws<ArgumentException>(() =>
            PixelRedactionEngine.ApplyRedactionsAndStripMetadata(sample, "sample.png", tooMany));
    }
}
