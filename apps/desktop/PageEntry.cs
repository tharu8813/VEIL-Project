// SPDX-License-Identifier: MPL-2.0
namespace Veil.Desktop;

internal sealed record PageEntry(string Title, string Url, DateTimeOffset Visited, Guid? FolderId = null)
{
    public override string ToString() => $"{Title}   ·   {Url}";
}
