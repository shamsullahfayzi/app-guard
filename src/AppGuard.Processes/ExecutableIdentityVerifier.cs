using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Processes;

public enum ExecutableKind { Dedicated, SharedOrBrokered }

public enum ImageIdentityStatus { Verified, Mutable, Ambiguous, HashMismatch, Unavailable }

/// <summary>Verifies an administrator-enrolled dedicated image on local NTFS.</summary>
public static partial class ExecutableIdentityVerifier
{
    private const int MaxPath = 260;
    private const long MaxImageBytes = 128 * 1024 * 1024;
    private const FileSystemRights SecurityChanges = FileSystemRights.Delete | FileSystemRights.ChangePermissions |
        FileSystemRights.TakeOwnership | (FileSystemRights)0x50000000; // GENERIC_WRITE and GENERIC_ALL
    private const FileSystemRights ContentChanges = FileSystemRights.WriteData | FileSystemRights.AppendData |
        FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;

    public static ImageIdentityStatus Verify(string path, ReadOnlySpan<byte> expectedSha256, ExecutableKind kind)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (kind != ExecutableKind.Dedicated || expectedSha256.Length != 32 ||
            path.Length is < 8 or >= MaxPath || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path[2] != '\\' || path.AsSpan(2).Contains(':') || path.Contains('/'))
        {
            return ImageIdentityStatus.Ambiguous;
        }

        try
        {
            string canonical = Path.GetFullPath(path);
            if (!string.Equals(path, canonical, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
            {
                return ImageIdentityStatus.Ambiguous;
            }

            string root = Path.GetPathRoot(canonical)!;
            var drive = new DriveInfo(root);
            if (drive.DriveType != DriveType.Fixed || !string.Equals(drive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
            {
                return ImageIdentityStatus.Ambiguous;
            }

            string[] parts = canonical[root.Length..].Split('\\');
            string directory = root;
            for (int i = 0; i < parts.Length; i++)
            {
                if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                    return ImageIdentityStatus.Ambiguous;
                const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
                var rights = SecurityChanges | FileSystemRights.DeleteSubdirectoriesAndFiles |
                    (i == parts.Length - 1 ? ContentChanges : FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes);
                if (!IsAdministratorControlled(new DirectoryInfo(directory).GetAccessControl(sections), rights))
                    return ImageIdentityStatus.Mutable;
                directory = Path.Combine(directory, parts[i]);
            }

            if ((File.GetAttributes(canonical) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                return ImageIdentityStatus.Ambiguous;

            using var image = new FileStream(canonical, FileMode.Open, FileAccess.Read, FileShare.Read);
            var security = image.GetAccessControl();
            if (!IsAdministratorControlled(security, SecurityChanges | ContentChanges))
                return ImageIdentityStatus.Mutable;

            if (!GetFileInformationByHandle(image.SafeFileHandle, out var info))
                return ImageIdentityStatus.Unavailable;
            if (info.Links != 1 || !MatchesFinalPath(image.SafeFileHandle, canonical))
                return ImageIdentityStatus.Ambiguous;
            if (image.Length is <= 0 or > MaxImageBytes)
                return ImageIdentityStatus.Unavailable;

            Span<byte> actual = stackalloc byte[32];
            SHA256.HashData(image, actual);
            return CryptographicOperations.FixedTimeEquals(actual, expectedSha256)
                ? ImageIdentityStatus.Verified : ImageIdentityStatus.HashMismatch;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            System.Security.SecurityException or InvalidOperationException or NotSupportedException)
        {
            return ImageIdentityStatus.Unavailable;
        }
    }

    /// <summary>Checks a service data directory and the ancestry that protects its name.</summary>
    public static bool IsProtectedDirectory(string path)
    {
        string full = Path.GetFullPath(path);
        if (!string.Equals(full, path, StringComparison.OrdinalIgnoreCase) ||
            full.Length >= MaxPath || full.Length < 4 || !char.IsAsciiLetter(full[0]) ||
            full[1] != ':' || full[2] != '\\' || full.AsSpan(2).Contains(':'))
            return false;
        var drive = new DriveInfo(Path.GetPathRoot(full)!);
        if (drive.DriveType != DriveType.Fixed || !string.Equals(drive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
            return false;
        var folder = new DirectoryInfo(full);
        const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
        for (DirectoryInfo? entry = folder; entry is not null; entry = entry.Parent)
        {
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            var mutation = SecurityChanges | FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
            if (entry == folder) mutation |= ContentChanges;
            if (!IsAdministratorControlled(entry.GetAccessControl(sections), mutation)) return false;
        }
        return true;
    }

    public static bool IsProtectedFile(FileStream file, string exactPath)
    {
        ArgumentNullException.ThrowIfNull(file);
        return GetFileInformationByHandle(file.SafeFileHandle, out var info) && info.Links == 1 &&
            (info.Attributes & (uint)FileAttributes.ReparsePoint) == 0 &&
            MatchesFinalPath(file.SafeFileHandle, exactPath) &&
            IsAdministratorControlled(file.GetAccessControl(), SecurityChanges | ContentChanges);
    }

    private static bool IsAdministratorControlled(FileSystemSecurity security, FileSystemRights mutationRights)
    {
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (descriptor.Owner is null || !IsTrusted(descriptor.Owner) || descriptor.DiscretionaryAcl is not { } acl)
            return false;

        // Treat an unknown ACE or a write allow conservatively, regardless of preceding deny ACEs.
        foreach (GenericAce ace in acl)
        {
            if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
            if (ace is not CommonAce { IsCallback: false } access) return false;
            if (access.AceQualifier == AceQualifier.AccessAllowed &&
                ((FileSystemRights)access.AccessMask & mutationRights) != 0 && !IsTrusted(access.SecurityIdentifier))
                return false;
        }
        return true;
    }

    private static bool IsTrusted(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
        sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; // TrustedInstaller

    private static unsafe bool MatchesFinalPath(SafeFileHandle handle, string path)
    {
        const string prefix = @"\\?\";
        Span<char> name = stackalloc char[MaxPath + 4];
        fixed (char* buffer = name)
        {
            uint length = GetFinalPathNameByHandle(handle, buffer, (uint)name.Length, 0);
            return length > prefix.Length && length < name.Length &&
                name[..prefix.Length].SequenceEqual(prefix) &&
                name[prefix.Length..(int)length].Equals(path, StringComparison.OrdinalIgnoreCase);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW")]
    private static unsafe partial uint GetFinalPathNameByHandle(SafeFileHandle handle, char* path, uint length, uint flags);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation information);
}
