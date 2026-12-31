using System.Security.Cryptography;
using System.Text;
using Harbor.Core.Crypto;
using Xunit;

namespace Harbor.Core.Tests;

public class CryptoPrimitivesTests
{
    [Fact]
    public void Argon2id_Production64MiBProfile_IsDeterministicAndSaltSensitive()
    {
        byte[] salt1 = CryptoPrimitives.GenerateRandomBytes(32);
        byte[] salt2 = CryptoPrimitives.GenerateRandomBytes(32);
        var prod = new Argon2Parameters(65536, 3, 2);

        byte[] k1 = CryptoPrimitives.DeriveKeyArgon2id("correct-horse-battery-staple!", salt1, prod);
        byte[] k2 = CryptoPrimitives.DeriveKeyArgon2id("correct-horse-battery-staple!", salt1, prod);
        byte[] k3 = CryptoPrimitives.DeriveKeyArgon2id("correct-horse-battery-staple!", salt2, prod);

        Assert.Equal(32, k1.Length);
        Assert.True(CryptoPrimitives.FixedTimeEquals(k1, k2));
        Assert.False(CryptoPrimitives.FixedTimeEquals(k1, k3));
    }

    [Fact]
    public void Argon2id_BlocksParameterDowngradeAttack()
    {
        byte[] salt = CryptoPrimitives.GenerateRandomBytes(32);
        var weakMemory = new Argon2Parameters(1024, 3, 2);
        var weakIter = new Argon2Parameters(65536, 1, 2);

        Assert.Throws<CryptographicException>(() =>
            CryptoPrimitives.DeriveKeyArgon2id("strong-passphrase-123", salt, weakMemory, allowFastTestProfile: false));
        Assert.Throws<CryptographicException>(() =>
            CryptoPrimitives.DeriveKeyArgon2id("strong-passphrase-123", salt, weakIter, allowFastTestProfile: false));
    }

    [Fact]
    public void AesGcm_RoundtripAndSingleBitTamperRejection()
    {
        byte[] key = CryptoPrimitives.GenerateRandomBytes(32);
        byte[] plaintext = Encoding.UTF8.GetBytes("Top-secret passport ID: X49281736");
        byte[] aad = Encoding.UTF8.GetBytes("harbor:v1:record:vault1:rec1");

        CipherBlob blob = CryptoPrimitives.EncryptAesGcm(key, plaintext, aad);
        byte[] decrypted = CryptoPrimitives.DecryptAesGcm(key, blob.Nonce, blob.Ciphertext, blob.Tag, aad);
        Assert.Equal(plaintext, decrypted);

        // Tamper 1 bit in ciphertext
        byte[] badCipher = (byte[])blob.Ciphertext.Clone();
        badCipher[0] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() =>
            CryptoPrimitives.DecryptAesGcm(key, blob.Nonce, badCipher, blob.Tag, aad));

        // Tamper 1 bit in tag
        byte[] badTag = (byte[])blob.Tag.Clone();
        badTag[^1] ^= 0x80;
        Assert.ThrowsAny<CryptographicException>(() =>
            CryptoPrimitives.DecryptAesGcm(key, blob.Nonce, blob.Ciphertext, badTag, aad));

        // Wrong AAD (context-binding defense)
        byte[] wrongAad = Encoding.UTF8.GetBytes("harbor:v1:record:vault1:rec2");
        Assert.ThrowsAny<CryptographicException>(() =>
            CryptoPrimitives.DecryptAesGcm(key, blob.Nonce, blob.Ciphertext, blob.Tag, wrongAad));
    }

    [Fact]
    public void PassphraseStrengthEvaluator_RejectsCommonOrShortAndScoresStrongHigh()
    {
        Assert.False(CryptoPrimitives.EvaluatePassphraseStrength("short").MeetsMinimumPolicy);
        Assert.False(CryptoPrimitives.EvaluatePassphraseStrength("password1234").MeetsMinimumPolicy);
        Assert.True(CryptoPrimitives.EvaluatePassphraseStrength("Cedar!River#84-Harbor").MeetsMinimumPolicy);
        Assert.True(CryptoPrimitives.EvaluatePassphraseStrength("Cedar!River#84-Harbor").Score >= 3);
    }

    [Fact]
    public void DpapiProtector_RoundtripCurrentUser()
    {
        byte[] dek = CryptoPrimitives.GenerateRandomBytes(32);
        byte[] entropy = CryptoPrimitives.GenerateRandomBytes(32);
        byte[] protectedBytes = DpapiProtector.ProtectForCurrentUser(dek, entropy);

        Assert.NotEqual(dek, protectedBytes);
        byte[] unprotected = DpapiProtector.UnprotectForCurrentUser(protectedBytes, entropy);
        Assert.Equal(dek, unprotected);
    }
}
