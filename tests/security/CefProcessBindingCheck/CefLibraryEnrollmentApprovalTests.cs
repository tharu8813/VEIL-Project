// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.VolumeBroker;

internal static class CefLibraryEnrollmentApprovalTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        { refused = true; }
        Check(refused, "Invalid or consumed enrollment approval was accepted.");
    }

    private static void CheckRegisteredImageIdentity()
    {
        string directory = Directory.CreateTempSubdirectory("veil-image-id-").FullName;
        string image = Path.Combine(directory, "registered.vhdx");
        string replacement = Path.Combine(directory, "replacement.vhdx");
        string original = Path.Combine(directory, "original.vhdx");
        try
        {
            File.WriteAllText(image, "synthetic image");
            File.WriteAllText(replacement, "synthetic image");
            Native.RegisteredImageIdentity expected;
            using (var pin = Native.OpenRegisteredImageIdentity(image))
            {
                expected = Native.ObserveRegisteredImageIdentity(pin, image);
                Native.RequireRegisteredImageIdentity(image, expected);
                // A file ID does not authenticate content: a legitimate
                // writer can change bytes while this metadata handle exists.
                File.WriteAllText(image, "changed synthetic bytes");
                Check(Native.ObserveRegisteredImageIdentity(pin, image) == expected,
                    "Metadata observation incorrectly changed on content write.");
                Native.RequireRegisteredImageIdentity(image, expected);
                Reject(() => Native.RequireRegisteredImageIdentity(replacement, expected));
            }
            File.Move(image, original);
            File.Move(replacement, image);
            Reject(() => Native.RequireRegisteredImageIdentity(image, expected));
            Native.RequireRegisteredImageIdentity(original, expected);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    private sealed class SlowReadStream(byte[] data) : MemoryStream(data)
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            Thread.Sleep(30);
            return base.Read(buffer, offset, count);
        }
    }

    private static void CheckReviewedAttachHash()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(1024 * 1024 + 37);
        using var image = new MemoryStream(bytes);
        Check(CefLibraryEnrollmentApproval.HashDetachedForAttach(image, TimeSpan.FromSeconds(10))
            .SequenceEqual(SHA256.HashData(bytes)), "Reviewed attach hash mismatch.");
        Check(image.Position == bytes.Length, "Reviewed attach hash did not consume complete image.");
        Reject(() => CefLibraryEnrollmentApproval.HashDetachedForAttach(image, TimeSpan.FromSeconds(10)));
        image.Position = 0;
        Reject(() => CefLibraryEnrollmentApproval.HashDetachedForAttach(image, TimeSpan.Zero));
        using var empty = new MemoryStream();
        Reject(() => CefLibraryEnrollmentApproval.HashDetachedForAttach(empty, TimeSpan.FromSeconds(10)));
        using var slow = new SlowReadStream(bytes);
        bool timedOut = false;
        try { _ = CefLibraryEnrollmentApproval.HashDetachedForAttach(slow, TimeSpan.FromMilliseconds(1)); }
        catch (TimeoutException) { timedOut = true; }
        Check(timedOut, "Reviewed attach hash ignored elapsed budget.");
    }

    private static void CheckMountedDeviceBinding()
    {
        const string expected = @"\\.\PhysicalDrive12";
        Check(Native.ParsePhysicalDiskNumber(expected) == 12, "Native disk path was not parsed.");
        Check(Native.ParsePhysicalDiskNumber(@"\\.\PhysicalDrive0") == 0, "Disk zero is valid.");
        Native.RequirePhysicalDiskMatch(expected, @"\\.\PHYSICALDRIVE12", 12);
        foreach (string? malformed in new string?[] { null, "", @"C:\PhysicalDrive12",
            @"\\.\PhysicalDrive", @"\\.\PhysicalDrive-1", @"\\.\PhysicalDrive012",
            @"\\.\PhysicalDrive12 ", @"\\.\PhysicalDrive4294967296", @"\\.\PhysicalDrive12\other" })
            Reject(() => Native.RequirePhysicalDiskMatch(expected, malformed, 12));
        Reject(() => Native.RequirePhysicalDiskMatch(expected, @"\\.\PhysicalDrive13", 12));
        Reject(() => Native.RequirePhysicalDiskMatch(expected, expected, 13));
        Reject(() => Native.RequirePhysicalDiskMatch(expected, expected, null));
    }

    internal static void Run()
    {
        CheckMountedDeviceBinding();
        CheckReviewedAttachHash();
        CheckRegisteredImageIdentity();
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra);
        var store = Guid.NewGuid();
        byte[] registration = "synthetic registered identity"u8.ToArray();
        byte[] approval = new byte[CefLibraryEnrollmentApproval.Size];
        "VEILNEW1"u8.CopyTo(approval);
        Check(store.TryWriteBytes(approval.AsSpan(8, 16)), "Fixture store encoding failed.");
        SHA256.HashData(registration, approval.AsSpan(24, 32));
        byte[] review = new byte[CefLibraryEnrollmentApproval.ReviewSize];
        "VEILREV1"u8.CopyTo(review);
        approval.AsSpan(8, 48).CopyTo(review.AsSpan(8, 48));
        SHA256.HashData("synthetic image"u8, review.AsSpan(56, 32));
        SHA256.HashData("synthetic independent review only"u8, review.AsSpan(88, 32));
        SHA256.HashData(review, approval.AsSpan(56, 32));
        CefLibraryEnrollmentApproval.RequireReview(approval, review, store, registration);
        byte[] observedImage = SHA256.HashData("synthetic image"u8);
        CefLibraryEnrollmentApproval.RequireDetachedImage(approval, review, store, registration, observedImage);
        Reject(() => CefLibraryEnrollmentApproval.RequireDetachedImage(approval, review, store, registration, new byte[32]));
        Reject(() => CefLibraryEnrollmentApproval.RequireDetachedImage(approval, review, store, registration, observedImage[..^1]));
        Reject(() => CefLibraryEnrollmentApproval.RequireDetachedImage(approval, review, Guid.NewGuid(), registration, observedImage));
        Reject(() => CefLibraryEnrollmentApproval.RequireDetachedImage(approval, review, store, "different"u8, observedImage));
        foreach (int offset in new[] { 0, 8, 24, 56, 88, 119 })
        {
            byte[] altered = (byte[])review.Clone();
            altered[offset] ^= 1;
            Reject(() => CefLibraryEnrollmentApproval.RequireReview(approval, altered, store, registration));
        }
        Reject(() => CefLibraryEnrollmentApproval.RequireReview(approval, review[..^1], store, registration));
        Reject(() => CefLibraryEnrollmentApproval.RequireReview(approval, [.. review, 0], store, registration));
        CefLibraryEnrollmentApproval.Require(approval, store, registration);
        Reject(() => CefLibraryEnrollmentApproval.Require(approval, Guid.NewGuid(), registration));
        Reject(() => CefLibraryEnrollmentApproval.Require(approval, store, "different"u8));
        Reject(() => CefLibraryEnrollmentApproval.Require(approval[..^1], store, registration));
        byte[] missingEvidence = (byte[])approval.Clone();
        Array.Clear(missingEvidence, 56, 32);
        Reject(() => CefLibraryEnrollmentApproval.Require(missingEvidence, store, registration));
        Reject(() => { using var ignored = CefLibraryEnrollmentApprovalLease.ClaimInstalled(store, registration, () => true); });

        foreach (string mode in new[] { "success", "missing", "wrong", "denied", "partial", "revoked", "review-missing", "review-tampered", "review-short" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-approval-").FullName;
            string source = Path.Combine(directory, "library-enrollment.approval");
            string target = Path.Combine(directory, "library-enrollment.claim");
            string reviewPath = Path.Combine(directory, "library-enrollment.review");
            try
            {
                if (mode != "missing")
                {
                    using var file = new FileInfo(source).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    file.Write(mode == "wrong" ? missingEvidence : approval);
                    file.Flush(true);
                }
                if (mode != "review-missing")
                {
                    byte[] bytes = (byte[])review.Clone();
                    if (mode == "review-tampered") bytes[119] ^= 1;
                    if (mode == "review-short") bytes = bytes[..^1];
                    using var file = new FileInfo(reviewPath).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    file.Write(bytes);
                    file.Flush(true);
                }
                if (mode == "partial")
                {
                    using var file = new FileInfo(target).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    file.Flush(true);
                }
                bool Fresh() => mode != "denied" && (mode != "revoked" || !File.Exists(target));
                if (mode == "success")
                {
                    using (var lease = CefLibraryEnrollmentApprovalLease.ClaimFixture(directory, store, registration, Fresh, sid))
                    {
                        lease.RequireCurrent();
                        Reject(() => File.WriteAllBytes(source, approval));
                        Reject(() => File.Delete(target));
                        Reject(() => File.WriteAllBytes(reviewPath, review));
                        Reject(() => File.Delete(reviewPath));
                    }
                }
                else Reject(() =>
                {
                    using var lease = CefLibraryEnrollmentApprovalLease.ClaimFixture(directory, store, registration, Fresh, sid);
                });
                Check(File.Exists(target) == (mode is "success" or "partial" or "revoked"),
                    "Unexpected enrollment claim evidence: " + mode);
                if (File.Exists(target))
                {
                    byte[] before = File.ReadAllBytes(target);
                    Check(mode == "partial" ? before.Length == 0 :
                        before.SequenceEqual(CefLibraryEnrollmentApproval.Claim(approval)), "Incorrect claim receipt.");
                    // A new session, with fresh authority, still cannot reuse a consumed claim.
                    Reject(() =>
                    {
                        using var again = CefLibraryEnrollmentApprovalLease.ClaimFixture(directory, store, registration, () => true, sid);
                    });
                    Check(File.ReadAllBytes(target).SequenceEqual(before), "Consumed approval claim was modified.");
                }
            }
            finally
            {
                File.Delete(target);
                File.Delete(source);
                File.Delete(reviewPath);
                Directory.Delete(directory);
            }
        }
        Console.WriteLine("PASS: independent approval binding and durable one-shot claim");
    }
}
