using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Harbor.Desktop.Native;

internal static class DwmHelper
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwcpRound = 2;

    private const uint WdaNone = 0x00000000;
    private const uint WdaExcludeFromCapture = 0x00000011;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(
        IntPtr hwnd,
        int dwAttribute,
        ref int pvAttribute,
        int cbAttribute);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [StructLayout(LayoutKind.Sequential)]
    internal struct LastInputInfo
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    internal static extern bool GetLastInputInfo(ref LastInputInfo plii);

    public static void ApplyWindowChromeAttributes(Window window, bool darkMode)
    {
        var helper = new WindowInteropHelper(window);
        if (helper.Handle == IntPtr.Zero)
        {
            return;
        }

        int corner = DwmwcpRound;
        _ = DwmSetWindowAttribute(helper.Handle, DwmwaWindowCornerPreference, ref corner, sizeof(int));

        int dark = darkMode ? 1 : 0;
        _ = DwmSetWindowAttribute(helper.Handle, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int));
    }

    public static void ApplyScreenCaptureProtection(Window window, bool blockCapture)
    {
        var helper = new WindowInteropHelper(window);
        if (helper.Handle == IntPtr.Zero)
        {
            return;
        }

        _ = SetWindowDisplayAffinity(helper.Handle, blockCapture ? WdaExcludeFromCapture : WdaNone);
    }

    public static TimeSpan GetSystemIdleTime()
    {
        var info = new LastInputInfo { cbSize = (uint)Marshal.SizeOf<LastInputInfo>() };
        if (!GetLastInputInfo(ref info))
        {
            return TimeSpan.Zero;
        }

        uint tickNow = unchecked((uint)Environment.TickCount);
        uint elapsedMs = unchecked(tickNow - info.dwTime);
        return TimeSpan.FromMilliseconds(elapsedMs);
    }
}
