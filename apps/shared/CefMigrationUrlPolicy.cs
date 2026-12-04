// SPDX-License-Identifier: MPL-2.0
using System.Globalization;

namespace Veil.Shared;

// Metadata-only policy, not permission to navigate or make a network
// request. Both desktop and broker can use the same closed URL boundary.
// Never resolve names, normalize stored strings, or grant HTTPS exceptions.
internal static class CefMigrationUrlPolicy
{
    internal static bool Allowed(string url)
    {
        if (string.IsNullOrEmpty(url) || url.Length > 2048 ||
            url.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) ||
                char.GetUnicodeCategory(c) == UnicodeCategory.Format || c == '\\'))
            return false;
        int start = url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? 8 :
            url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? 7 : 0;
        if (start == 0 || start == url.Length) return false;
        int end = url.IndexOfAny(['/', '?', '#'], start);
        if (end < 0) end = url.Length;
        var authority = url.AsSpan(start, end - start);
        if (authority.IsEmpty || authority.IndexOfAny('@', '%') >= 0) return false;
        for (int i = start; i < url.Length; i++)
        {
            if (url[i] != '%') continue;
            if (i + 2 >= url.Length || !Uri.IsHexDigit(url[i + 1]) || !Uri.IsHexDigit(url[i + 2]))
                return false;
            int value = Uri.FromHex(url[i + 1]) * 16 + Uri.FromHex(url[i + 2]);
            if (value < 32 || value == 127) return false;
            i += 2;
        }
        return Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.IsWellFormedOriginalString() && uri.Scheme is "http" or "https" &&
            uri.HostNameType is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6 &&
            uri.Host.Length != 0 && uri.UserInfo.Length == 0 && uri.Port is >= 1 and <= 65535;
    }
}
