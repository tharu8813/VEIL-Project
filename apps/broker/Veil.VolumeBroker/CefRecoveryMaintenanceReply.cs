// SPDX-License-Identifier: MPL-2.0
namespace Veil.VolumeBroker;

internal enum CefRecoveryMaintenanceStatus : byte
{
    Refused = 0, Review = 1, Finalized = 2, RecoveryRequired = 3, CompletionUncertain = 4
}

// Exactly one message: 8-byte magic, one status byte and, ONLY for a
// successful export, the bounded detached review record. No error details.
internal sealed class CefRecoveryMaintenanceReply
{
    internal const int HeaderSize = 9;
    internal const int MaximumSize = HeaderSize + CefLibraryRecoveryReviewExport.Size;
    internal CefRecoveryMaintenanceStatus Status { get; }
    internal CefLibraryRecoveryReviewExport? Export { get; }

    private CefRecoveryMaintenanceReply(CefRecoveryMaintenanceStatus status,
        CefLibraryRecoveryReviewExport? export)
    {
        Status = status; Export = export;
    }

    internal static CefRecoveryMaintenanceReply FromResult(CefRecoveryMaintenanceOperation operation,
        CefLibraryRecoveryReviewExport? export, CefLibraryRecoveryFinalizationResult? finalization)
    {
        return operation switch
        {
            CefRecoveryMaintenanceOperation.ExportReview when finalization is null =>
                new(export is null ? CefRecoveryMaintenanceStatus.Refused : CefRecoveryMaintenanceStatus.Review, export),
            CefRecoveryMaintenanceOperation.Finalize when export is null =>
                new(finalization switch
                {
                    null or CefLibraryRecoveryFinalizationResult.Refused => CefRecoveryMaintenanceStatus.Refused,
                    CefLibraryRecoveryFinalizationResult.Finalized => CefRecoveryMaintenanceStatus.Finalized,
                    CefLibraryRecoveryFinalizationResult.RecoveryRequired => CefRecoveryMaintenanceStatus.RecoveryRequired,
                    CefLibraryRecoveryFinalizationResult.CompletionUncertain => CefRecoveryMaintenanceStatus.CompletionUncertain,
                    _ => throw new InvalidDataException("Unknown finalization receipt.")
                }, null),
            _ => throw new InvalidDataException("Mismatched maintenance receipt.")
        };
    }

    internal byte[] CopyRecord()
    {
        byte[] bytes = new byte[Export is null ? HeaderSize : MaximumSize];
        "VEILMNR1"u8.CopyTo(bytes);
        bytes[8] = (byte)Status;
        if (Export is not null) Export.CopyRecord().CopyTo(bytes, HeaderSize);
        return bytes;
    }

    internal static CefRecoveryMaintenanceReply Parse(CefRecoveryMaintenanceOperation operation, ReadOnlySpan<byte> bytes)
    {
        if (!Enum.IsDefined(operation) || bytes.Length < HeaderSize || bytes.Length > MaximumSize ||
            !bytes[..8].SequenceEqual("VEILMNR1"u8))
            throw new InvalidDataException("Invalid maintenance response.");
        var status = (CefRecoveryMaintenanceStatus)bytes[8];
        if (operation == CefRecoveryMaintenanceOperation.ExportReview && status == CefRecoveryMaintenanceStatus.Review &&
            bytes.Length == MaximumSize)
            return new(status, CefLibraryRecoveryReviewExport.Parse(bytes[HeaderSize..]));
        if (bytes.Length != HeaderSize || (status != CefRecoveryMaintenanceStatus.Refused &&
            (operation != CefRecoveryMaintenanceOperation.Finalize || status is not
                (CefRecoveryMaintenanceStatus.Finalized or CefRecoveryMaintenanceStatus.RecoveryRequired or
                    CefRecoveryMaintenanceStatus.CompletionUncertain))))
            throw new InvalidDataException("Unexpected maintenance response status or length.");
        return new(status, null);
    }
}
