namespace Harbor.Core.Security;

public static class VirtualOriginGuard
{
    public const string TrustedHost = "harbor.app.local";
    public const string VirtualOrigin = "https://" + TrustedHost;

    public static bool IsTrustedVirtualOrigin(string? sourceUri)
    {
        if (string.IsNullOrWhiteSpace(sourceUri))
        {
            return false;
        }

        if (!Uri.TryCreate(sourceUri, UriKind.Absolute, out Uri? uri))
        {
            return false;
        }

        return string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)
               && string.Equals(uri.Host, TrustedHost, StringComparison.OrdinalIgnoreCase)
               && uri.IsDefaultPort
               && string.IsNullOrEmpty(uri.UserInfo);
    }
}
