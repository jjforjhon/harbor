using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace Harbor.Core.Crypto;

public sealed record Argon2Parameters(
    int MemorySizeKiB = CryptoPrimitives.DefaultMemorySizeKiB,
    int Iterations = CryptoPrimitives.DefaultIterations,
    int DegreeOfParallelism = CryptoPrimitives.DefaultParallelism);

public sealed record CipherBlob(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

public sealed record PassphraseAssessment(
    int Score,
    string Label,
    double EntropyBits,
    string EstimatedCrackTime,
    bool MeetsMinimumPolicy,
    IReadOnlyList<string> Feedback);

public static class CryptoPrimitives
{
    public const int KeyLengthBytes = 32;
    public const int SaltLengthBytes = 32;
    public const int NonceLengthBytes = 12;
    public const int TagLengthBytes = 16;

    public const int DefaultMemorySizeKiB = 65536; // 64 MiB
    public const int DefaultIterations = 3;
    public const int DefaultParallelism = 2;

    public const int MinProductionMemorySizeKiB = 16384; // 16 MiB minimum to block downgrade
    public const int MinIterations = 2;
    public const int MinParallelism = 1;
    public const int MaxMemorySizeKiB = 1048576; // 1 GiB upper bound to prevent DoS via tampered header
    public const int MaxIterations = 20;
    public const int MaxParallelism = 16;
    public const int MinPassphraseLength = 10;

    private static readonly HashSet<string> CommonWeakPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password123", "password1234", "1234567890", "123456789012", "qwerty12345",
        "letmein1234", "welcome1234", "admin123456", "harbor12345", "harborvault",
        "iloveyou123", "masterpassword", "changeme123", "passphrase1", "0000000000",
        "1111111111", "abcdefghij", "qwertyuiop", "supersecret", "trustno1234"
    };

    public static void ValidateArgon2Parameters(Argon2Parameters parameters, bool allowFastTestProfile = false)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        int minMemory = allowFastTestProfile ? 1024 : MinProductionMemorySizeKiB;
        int minIter = allowFastTestProfile ? 1 : MinIterations;

        if (parameters.MemorySizeKiB < minMemory || parameters.MemorySizeKiB > MaxMemorySizeKiB)
        {
            throw new CryptographicException($"Invalid Argon2id memory parameter: {parameters.MemorySizeKiB} KiB.");
        }

        if (parameters.Iterations < minIter || parameters.Iterations > MaxIterations)
        {
            throw new CryptographicException($"Invalid Argon2id iteration parameter: {parameters.Iterations}.");
        }

        if (parameters.DegreeOfParallelism < MinParallelism || parameters.DegreeOfParallelism > MaxParallelism)
        {
            throw new CryptographicException($"Invalid Argon2id parallelism parameter: {parameters.DegreeOfParallelism}.");
        }
    }

    public static byte[] GenerateRandomBytes(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        return RandomNumberGenerator.GetBytes(length);
    }

    public static byte[] DeriveKeyArgon2id(
        ReadOnlySpan<byte> passphraseUtf8,
        ReadOnlySpan<byte> salt,
        Argon2Parameters parameters,
        int outputLength = KeyLengthBytes,
        bool allowFastTestProfile = false)
    {
        ValidateArgon2Parameters(parameters, allowFastTestProfile);
        if (salt.Length < 16 || salt.Length > 128)
        {
            throw new CryptographicException("Invalid salt length.");
        }

        if (outputLength < 16 || outputLength > 64)
        {
            throw new CryptographicException("Invalid derived key length.");
        }

        byte[] passwordCopy = passphraseUtf8.ToArray();
        byte[] saltCopy = salt.ToArray();
        try
        {
            using var argon2 = new Argon2id(passwordCopy)
            {
                Salt = saltCopy,
                MemorySize = parameters.MemorySizeKiB,
                Iterations = parameters.Iterations,
                DegreeOfParallelism = parameters.DegreeOfParallelism
            };
            return argon2.GetBytes(outputLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordCopy);
            CryptographicOperations.ZeroMemory(saltCopy);
        }
    }

    public static byte[] DeriveKeyArgon2id(
        string passphrase,
        ReadOnlySpan<byte> salt,
        Argon2Parameters parameters,
        int outputLength = KeyLengthBytes,
        bool allowFastTestProfile = false)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        byte[] utf8 = Encoding.UTF8.GetBytes(passphrase);
        try
        {
            return DeriveKeyArgon2id(utf8, salt, parameters, outputLength, allowFastTestProfile);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    public static byte[] DeriveSubkey(
        ReadOnlySpan<byte> masterKey,
        ReadOnlySpan<byte> salt,
        string contextInfo,
        int outputLength = KeyLengthBytes)
    {
        if (masterKey.Length != KeyLengthBytes)
        {
            throw new CryptographicException("Master key must be 32 bytes.");
        }

        byte[] infoBytes = Encoding.UTF8.GetBytes(contextInfo);
        byte[] output = new byte[outputLength];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, output, salt, infoBytes);
        return output;
    }

    public static CipherBlob EncryptAesGcm(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != KeyLengthBytes)
        {
            throw new CryptographicException("AES-256-GCM key must be 32 bytes.");
        }

        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLengthBytes);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagLengthBytes];

        using var aes = new AesGcm(key, TagLengthBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return new CipherBlob(nonce, ciphertext, tag);
    }

    public static byte[] DecryptAesGcm(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != KeyLengthBytes)
        {
            throw new CryptographicException("AES-256-GCM key must be 32 bytes.");
        }

        if (nonce.Length != NonceLengthBytes || tag.Length != TagLengthBytes)
        {
            throw new CryptographicException("Invalid AES-GCM nonce or authentication tag length.");
        }

        byte[] plaintext = new byte[ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, TagLengthBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    public static byte[] ComputeSha256(ReadOnlySpan<byte> data)
    {
        return SHA256.HashData(data);
    }

    public static string ComputeSha256Hex(ReadOnlySpan<byte> data)
    {
        return Convert.ToHexStringLower(SHA256.HashData(data));
    }

    public static byte[] ComputeHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        return HMACSHA256.HashData(key, data);
    }

    public static string ComputeHmacSha256Hex(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        return Convert.ToHexStringLower(HMACSHA256.HashData(key, data));
    }

    public static bool FixedTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    public static bool FixedTimeEqualsHex(string hexA, string hexB)
    {
        if (hexA.Length != hexB.Length || hexA.Length == 0)
        {
            return false;
        }

        byte[] a = Encoding.ASCII.GetBytes(hexA.ToLowerInvariant());
        byte[] b = Encoding.ASCII.GetBytes(hexB.ToLowerInvariant());
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    public static PassphraseAssessment EvaluatePassphraseStrength(string? passphrase)
    {
        string value = passphrase ?? string.Empty;
        var feedback = new List<string>();

        if (value.Length == 0)
        {
            return new PassphraseAssessment(0, "Empty", 0, "Instant", false, ["Enter at least 10 characters."]);
        }

        bool hasLower = false, hasUpper = false, hasDigit = false, hasSymbol = false, hasSpace = false;
        var uniqueChars = new HashSet<char>();
        foreach (char c in value)
        {
            uniqueChars.Add(c);
            if (char.IsLower(c)) hasLower = true;
            else if (char.IsUpper(c)) hasUpper = true;
            else if (char.IsDigit(c)) hasDigit = true;
            else if (char.IsWhiteSpace(c)) hasSpace = true;
            else hasSymbol = true;
        }

        int pool = 0;
        if (hasLower) pool += 26;
        if (hasUpper) pool += 26;
        if (hasDigit) pool += 10;
        if (hasSymbol) pool += 32;
        if (hasSpace) pool += 2;
        pool = Math.Max(pool, 10);

        double uniqueRatio = Math.Clamp((double)uniqueChars.Count / value.Length, 0.25, 1.0);
        double entropy = value.Length * Math.Log2(pool) * (0.55 + 0.45 * uniqueRatio);

        // Penalize long sequential or repeated patterns
        int sequentialPairs = 0;
        for (int i = 1; i < value.Length; i++)
        {
            int diff = Math.Abs(value[i] - value[i - 1]);
            if (diff == 0 || diff == 1) sequentialPairs++;
        }

        if (sequentialPairs > value.Length / 2)
        {
            entropy *= 0.55;
            feedback.Add("Avoid repeated or sequential characters.");
        }

        string normalized = value.Trim().Replace(" ", string.Empty);
        bool isCommon = CommonWeakPasswords.Contains(normalized);
        if (isCommon)
        {
            entropy = Math.Min(entropy, 18);
            feedback.Add("This passphrase is too common or predictable.");
        }

        if (value.Length < MinPassphraseLength)
        {
            feedback.Add($"Use at least {MinPassphraseLength} characters (14+ recommended).");
        }
        else if (value.Length < 14)
        {
            feedback.Add("Adding a fourth word or symbols increases resistance significantly.");
        }

        if (!(hasLower && hasUpper) && !hasSpace)
        {
            feedback.Add("Mix upper and lowercase letters, or use a multi-word passphrase.");
        }

        if (!hasDigit && !hasSymbol)
        {
            feedback.Add("Include a number or symbol for extra entropy.");
        }

        int score = entropy switch
        {
            < 34 => 0,
            < 52 => 1,
            < 70 => 2,
            < 92 => 3,
            _ => 4
        };

        if (value.Length < MinPassphraseLength || isCommon)
        {
            score = Math.Min(score, 1);
        }

        string label = score switch
        {
            0 => "Very Weak",
            1 => "Weak",
            2 => "Fair",
            3 => "Strong",
            _ => "Excellent"
        };

        string crackTime = score switch
        {
            0 => "Under 1 minute",
            1 => "Minutes to hours",
            2 => "Months (offline GPU)",
            3 => "Centuries (Argon2id)",
            _ => "Millennia+ (Argon2id)"
        };

        bool meetsPolicy = value.Length >= MinPassphraseLength && !isCommon && uniqueChars.Count >= 4;
        return new PassphraseAssessment(score, label, Math.Round(entropy, 1), crackTime, meetsPolicy, feedback);
    }
}
