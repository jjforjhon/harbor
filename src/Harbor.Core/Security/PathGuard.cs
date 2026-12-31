using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Harbor.Core.Security;

public static class PathGuard
{
    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static bool IsValidUuid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return Guid.TryParseExact(value, "D", out _) || Guid.TryParseExact(value, "N", out _);
    }

    public static string RequireValidUuid(string? value, string paramName = "id")
    {
        if (!IsValidUuid(value))
        {
            throw new ArgumentException("Identifier must be a valid UUID.", paramName);
        }

        return Guid.Parse(value!).ToString("D");
    }

    public static string EnsureContainedPath(string rootDirectory, string relativeOrCandidatePath)
    {
        if (string.IsNullOrWhiteSpace(rootDirectory))
        {
            throw new ArgumentException("Root directory must not be empty.", nameof(rootDirectory));
        }

        if (string.IsNullOrWhiteSpace(relativeOrCandidatePath))
        {
            throw new UnauthorizedAccessException("Blocked empty path.");
        }

        if (relativeOrCandidatePath.Any(c => c < 0x20 || c == '\0'))
        {
            throw new UnauthorizedAccessException("Blocked path containing control characters.");
        }

        if (relativeOrCandidatePath.Contains("..", StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException("Blocked path traversal sequence.");
        }

        // Reject NTFS Alternate Data Streams (e.g., file.txt:stream)
        int colonIndex = relativeOrCandidatePath.IndexOf(':');
        if (colonIndex >= 0)
        {
            bool isDriveLetter = colonIndex == 1 && char.IsAsciiLetter(relativeOrCandidatePath[0]);
            if (!isDriveLetter || relativeOrCandidatePath.IndexOf(':', 2) >= 0)
            {
                throw new UnauthorizedAccessException("Blocked alternate data stream or invalid drive specifier.");
            }
        }

        string normalizedRoot = Path.GetFullPath(rootDirectory);
        if (!normalizedRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            normalizedRoot += Path.DirectorySeparatorChar;
        }

        string candidate = Path.IsPathRooted(relativeOrCandidatePath)
            ? relativeOrCandidatePath
            : Path.Combine(normalizedRoot, relativeOrCandidatePath.TrimStart('\\', '/'));

        string fullCandidate = Path.GetFullPath(candidate);

        if (!fullCandidate.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("Blocked path escaping containment directory.");
        }

        // Check every relative path segment for Windows reserved device names
        string relativePart = fullCandidate[normalizedRoot.Length..];
        string[] segments = relativePart.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            string baseName = seg.Split('.')[0].TrimEnd(' ');
            if (ReservedDeviceNames.Contains(baseName))
            {
                throw new UnauthorizedAccessException($"Blocked Windows reserved device name: {seg}");
            }
        }

        // Block symlinks / junctions / reparse points at the target or any existing parent inside root
        string walk = normalizedRoot.TrimEnd(Path.DirectorySeparatorChar);
        foreach (string seg in segments)
        {
            walk = Path.Combine(walk, seg);
            if (File.Exists(walk) || Directory.Exists(walk))
            {
                FileAttributes attrs = File.GetAttributes(walk);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException("Blocked reparse point / symlink inside contained directory.");
                }
            }
        }

        return fullCandidate;
    }

    public static string SanitizeDisplayFileName(string? fileName, int maxLength = 120)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return "file";
        }

        string baseName = Path.GetFileName(fileName.Replace('\\', '/'));
        var invalid = Path.GetInvalidFileNameChars();
        var cleaned = new System.Text.StringBuilder(baseName.Length);
        foreach (char c in baseName)
        {
            if (c < 0x20 || invalid.Contains(c) || c == ':')
            {
                cleaned.Append('_');
            }
            else
            {
                cleaned.Append(c);
            }
        }

        string result = cleaned.ToString().Trim().Trim('.');
        if (string.IsNullOrEmpty(result))
        {
            return "file";
        }

        string nameOnly = Path.GetFileNameWithoutExtension(result);
        if (ReservedDeviceNames.Contains(nameOnly))
        {
            result = "_" + result;
        }

        if (result.Length > maxLength)
        {
            string ext = Path.GetExtension(result);
            int keep = Math.Max(1, maxLength - ext.Length);
            result = result[..keep] + ext;
        }

        return result;
    }

    public static void ApplyOwnerOnlyDirectoryAcl(string directoryPath)
    {
        try
        {
            Directory.CreateDirectory(directoryPath);
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            if (identity.User is null)
            {
                return;
            }

            var directoryInfo = new DirectoryInfo(directoryPath);
            DirectorySecurity security = new();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                identity.User,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            directoryInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or InvalidOperationException or IOException)
        {
            // Gracefully skip on filesystems/sandboxes that do not allow ACL updates.
        }
    }
}
