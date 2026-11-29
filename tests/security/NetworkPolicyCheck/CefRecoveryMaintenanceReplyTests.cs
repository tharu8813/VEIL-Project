// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefRecoveryMaintenanceReplyTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (InvalidDataException) { refused = true; }
        Check(refused, "Invalid maintenance response accepted.");
    }

    internal static void Run()
    {
        var export = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(Guid.NewGuid(),
            CefLibraryRecoveryDisposition.ArmedAnchored, SHA256.HashData("evidence"u8)), "registration"u8);
        var review = CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.ExportReview, export, null);
        byte[] bytes = review.CopyRecord();
        Check(bytes.Length == 98 && CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.ExportReview,
            bytes).Export!.CopyRecord().SequenceEqual(export.CopyRecord()), "Review response changed.");
        Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.Finalize, bytes));
        Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.ExportReview, bytes[..^1]));
        Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.ExportReview, [.. bytes, 0]));
        bytes[9] ^= 1;
        Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.ExportReview, bytes));
        foreach (var result in Enum.GetValues<CefLibraryRecoveryFinalizationResult>())
        {
            var reply = CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.Finalize, null, result);
            var expected = result switch
            {
                CefLibraryRecoveryFinalizationResult.Refused => CefRecoveryMaintenanceStatus.Refused,
                CefLibraryRecoveryFinalizationResult.Finalized => CefRecoveryMaintenanceStatus.Finalized,
                CefLibraryRecoveryFinalizationResult.RecoveryRequired => CefRecoveryMaintenanceStatus.RecoveryRequired,
                _ => CefRecoveryMaintenanceStatus.CompletionUncertain
            };
            byte[] record = reply.CopyRecord();
            Check(record.Length == 9 && CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.Finalize,
                record).Status == expected, "Finalization receipt changed.");
            if (expected != CefRecoveryMaintenanceStatus.Refused)
                Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.ExportReview, record));
            Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.Finalize, [.. record, 0]));
            record[8] = 255;
            Reject(() => CefRecoveryMaintenanceReply.Parse(CefRecoveryMaintenanceOperation.Finalize, record));
        }
        Reject(() => CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.Finalize, export, null));
        Reject(() => CefRecoveryMaintenanceReply.FromResult(CefRecoveryMaintenanceOperation.ExportReview, export,
            CefLibraryRecoveryFinalizationResult.Finalized));
        Console.WriteLine("PASS: exact maintenance replies, operation separation and uncertain receipt preservation");
    }
}
