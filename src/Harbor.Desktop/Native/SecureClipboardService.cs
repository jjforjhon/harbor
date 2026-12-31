using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Threading;
using Harbor.Core.Crypto;

namespace Harbor.Desktop.Native;

public sealed record ClipboardStatus(bool Active, int RemainingSeconds, int TotalSeconds, string Label);

public sealed class SecureClipboardService : IDisposable
{
    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 0x0002;
    private const uint GmemZeroInit = 0x0040;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormat(string lpszFormat);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);

    [DllImport("kernel32.dll")]
    private static extern UIntPtr GlobalSize(IntPtr hMem);

    private readonly DispatcherTimer _timer;
    private readonly uint _fmtExcludeMonitor;
    private readonly uint _fmtCanHistory;
    private readonly uint _fmtCanCloud;

    private byte[]? _lastSecretHash;
    private DateTimeOffset? _clearAtUtc;
    private int _totalSeconds;
    private string _label = string.Empty;

    public event Action<ClipboardStatus>? StatusChanged;

    public SecureClipboardService()
    {
        _fmtExcludeMonitor = RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing");
        _fmtCanHistory = RegisterClipboardFormat("CanIncludeInClipboardHistory");
        _fmtCanCloud = RegisterClipboardFormat("CanUploadDataToCloudClipboard");

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += OnTick;
    }

    public ClipboardStatus CopySecret(string secretText, string label, int clearAfterSeconds)
    {
        int clampedSeconds = Math.Clamp(clearAfterSeconds, 5, 120);
        byte[] utf8 = Encoding.UTF8.GetBytes(secretText);
        byte[] hash;
        try
        {
            hash = CryptoPrimitives.ComputeSha256(utf8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }

        if (!OpenClipboardWithRetry())
        {
            CryptographicOperations.ZeroMemory(hash);
            throw new InvalidOperationException("Windows clipboard is temporarily busy. Please try again.");
        }

        try
        {
            EmptyClipboard();
            SetUnicodeTextInternal(secretText);
            // Exclude secret from Windows Clipboard History (Win+V), cloud sync, and monitor processing.
            SetDwordFormatInternal(_fmtExcludeMonitor, 0);
            SetDwordFormatInternal(_fmtCanHistory, 0);
            SetDwordFormatInternal(_fmtCanCloud, 0);
        }
        finally
        {
            CloseClipboard();
        }

        ClearTrackedHash();
        _lastSecretHash = hash;
        _totalSeconds = clampedSeconds;
        _clearAtUtc = DateTimeOffset.UtcNow.AddSeconds(clampedSeconds);
        _label = label.Length > 36 ? label[..36] : label;
        _timer.Start();

        var status = new ClipboardStatus(true, clampedSeconds, clampedSeconds, _label);
        StatusChanged?.Invoke(status);
        return status;
    }

    public void ClearNowIfMatching(bool force = false)
    {
        if (_lastSecretHash is null && !force)
        {
            return;
        }

        if (!OpenClipboardWithRetry())
        {
            ClearStateAndNotify();
            return;
        }

        try
        {
            bool shouldClear = force;
            if (!shouldClear && _lastSecretHash is not null)
            {
                string? current = ReadUnicodeTextInternal();
                if (current is not null)
                {
                    byte[] utf8 = Encoding.UTF8.GetBytes(current);
                    try
                    {
                        byte[] currentHash = CryptoPrimitives.ComputeSha256(utf8);
                        shouldClear = CryptoPrimitives.FixedTimeEquals(currentHash, _lastSecretHash);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(utf8);
                    }
                }
            }

            if (shouldClear)
            {
                EmptyClipboard();
            }
        }
        finally
        {
            CloseClipboard();
        }

        ClearStateAndNotify();
    }

    private void OnTick(object? sender, EventArgs e)
    {
        if (_clearAtUtc is null || _lastSecretHash is null)
        {
            _timer.Stop();
            return;
        }

        int remaining = (int)Math.Ceiling((_clearAtUtc.Value - DateTimeOffset.UtcNow).TotalSeconds);
        if (remaining <= 0)
        {
            ClearNowIfMatching(force: false);
            return;
        }

        StatusChanged?.Invoke(new ClipboardStatus(true, remaining, _totalSeconds, _label));
    }

    private void ClearStateAndNotify()
    {
        _timer.Stop();
        ClearTrackedHash();
        _clearAtUtc = null;
        _totalSeconds = 0;
        _label = string.Empty;
        StatusChanged?.Invoke(new ClipboardStatus(false, 0, 0, string.Empty));
    }

    private void ClearTrackedHash()
    {
        if (_lastSecretHash is not null)
        {
            CryptographicOperations.ZeroMemory(_lastSecretHash);
            _lastSecretHash = null;
        }
    }

    private static bool OpenClipboardWithRetry()
    {
        for (int i = 0; i < 6; i++)
        {
            if (OpenClipboard(IntPtr.Zero))
            {
                return true;
            }
            Thread.Sleep(25);
        }

        return false;
    }

    private static void SetUnicodeTextInternal(string text)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(text + "\0");
        IntPtr hMem = GlobalAlloc(GmemMoveable | GmemZeroInit, (UIntPtr)bytes.Length);
        if (hMem == IntPtr.Zero)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new OutOfMemoryException("Unable to allocate clipboard memory.");
        }

        IntPtr ptr = GlobalLock(hMem);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(hMem);
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidOperationException("Unable to lock clipboard memory.");
        }

        try
        {
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
        }
        finally
        {
            GlobalUnlock(hMem);
            CryptographicOperations.ZeroMemory(bytes);
        }

        if (SetClipboardData(CfUnicodeText, hMem) == IntPtr.Zero)
        {
            GlobalFree(hMem);
        }
    }

    private static void SetDwordFormatInternal(uint formatId, int value)
    {
        if (formatId == 0)
        {
            return;
        }

        IntPtr hMem = GlobalAlloc(GmemMoveable | GmemZeroInit, (UIntPtr)sizeof(int));
        if (hMem == IntPtr.Zero)
        {
            return;
        }

        IntPtr ptr = GlobalLock(hMem);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(hMem);
            return;
        }

        try
        {
            Marshal.WriteInt32(ptr, value);
        }
        finally
        {
            GlobalUnlock(hMem);
        }

        if (SetClipboardData(formatId, hMem) == IntPtr.Zero)
        {
            GlobalFree(hMem);
        }
    }

    private static string? ReadUnicodeTextInternal()
    {
        IntPtr hMem = GetClipboardData(CfUnicodeText);
        if (hMem == IntPtr.Zero)
        {
            return null;
        }

        ulong size = GlobalSize(hMem).ToUInt64();
        if (size == 0 || size > 4 * 1024 * 1024)
        {
            return null;
        }

        IntPtr ptr = GlobalLock(hMem);
        if (ptr == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(ptr);
        }
        finally
        {
            GlobalUnlock(hMem);
        }
    }

    public void Dispose()
    {
        ClearNowIfMatching(force: false);
        _timer.Stop();
    }
}
