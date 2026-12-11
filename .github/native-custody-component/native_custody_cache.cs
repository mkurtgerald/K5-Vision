// Component-only native tests, compiled with the actual reviewed product sources.
// No installer, recording service, camera, user profile or real payload is touched.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;
using K5VisionDesktop;

internal static class K5CustodyCacheProof
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    { internal int Length; internal IntPtr Descriptor; internal int Inherit; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateDirectory(string path, ref SecurityAttributes security);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle file, uint control, byte[] input,
        int length, IntPtr output, int maximum, out int returned, IntPtr overlapped);

    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    private static readonly List<Dictionary<string, object>> Results = new List<Dictionary<string, object>>();
    private static readonly Dictionary<string, object> Observations = new Dictionary<string, object>();
    private static readonly string[] Mandatory = {
        "runtime/python.exe", "runtime/python312._pth", "K5VisionRecorder.exe", "K5VisionRecorder.xml",
        "licenses/WinSW-MIT.txt", "workers/donor-downloads.json", "workers/mediamtx.exe",
        "workers/caddy.exe", "workers/mediamtx-LICENSE", "workers/caddy-LICENSE"
    };
    private static string root, outside;
    private static byte[] manifest;
    private static int runs;
    private static string currentCase = "fixture_setup";

    private static void Require(bool condition)
    { if (!condition) throw new InvalidOperationException("Native custody component assertion failed"); }

    private static DirectorySecurity CodeDirectorySecurity()
    {
        DirectorySecurity security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)");
        return security;
    }

    private static FileSecurity CodeFileSecurity()
    {
        FileSecurity security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)");
        return security;
    }

    private static void CreateOwnedDirectory(string path)
    {
        byte[] raw = CodeDirectorySecurity().GetSecurityDescriptorBinaryForm();
        GCHandle pinned = GCHandle.Alloc(raw, GCHandleType.Pinned);
        try
        {
            SecurityAttributes security = new SecurityAttributes {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pinned.AddrOfPinnedObject(), Inherit = 0 };
            // Atomic CREATE: never adopt or remove a pre-existing directory.
            if (!CreateDirectory(path, ref security))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { pinned.Free(); }
    }

    private static void EnsureChildren(string path)
    {
        List<string> missing = new List<string>();
        for (string current = path; !Directory.Exists(current); current = Path.GetDirectoryName(current))
            missing.Add(current);
        missing.Reverse();
        foreach (string current in missing) CreateOwnedDirectory(current);
    }

    private static void WriteFile(string path, byte[] content)
    {
        EnsureChildren(Path.GetDirectoryName(path));
        using (FileStream stream = new FileStream(path, FileMode.CreateNew, FileSystemRights.Write,
            FileShare.None, 4096, FileOptions.None, CodeFileSecurity())) stream.Write(content, 0, content.Length);
    }

    private static byte[] Content(string relative)
    { return Encoding.ASCII.GetBytes("inert native custody component: " + relative + "\n"); }

    private static void Populate()
    {
        foreach (string relative in Mandatory) WriteFile(Path.Combine(root, relative.Replace('/', '\\')), Content(relative));
        for (int index = 0; index < 1200; index++)
        {
            string relative = "samples/d" + (index % 24).ToString("D2") + "/f" + index.ToString("D4") + ".bin";
            WriteFile(Path.Combine(root, relative.Replace('/', '\\')), Content(relative));
        }
        WriteFile(Path.Combine(root, "payload-manifest.json"), manifest);
        WriteFile(Path.Combine(outside, "witness.bin"), Encoding.ASCII.GetBytes("outside witness unchanged"));
    }

    private static void Case(string name, Action action)
    {
        currentCase = name;
        Stopwatch elapsed = Stopwatch.StartNew();
        action();
        Results.Add(new Dictionary<string, object> {
            { "case", name }, { "passed", true }, { "milliseconds", elapsed.Elapsed.TotalMilliseconds } });
    }

    private static void Refused(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (InvalidOperationException) { refused = true; }
        catch (UnauthorizedAccessException) { refused = true; }
        catch (IOException) { refused = true; }
        Require(refused);
    }

    private static void RemoveOwnedTree(string directory)
    {
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
        { Directory.Delete(directory, false); return; }
        foreach (string path in Directory.GetFileSystemEntries(directory))
        {
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                if ((attributes & FileAttributes.Directory) != 0) Directory.Delete(path, false);
                else File.Delete(path);
            }
            else if ((attributes & FileAttributes.Directory) != 0) RemoveOwnedTree(path);
            else File.Delete(path);
        }
        Directory.Delete(directory, false);
    }

    private static void TamperLeafAcl(string path)
    {
        FileSecurity security = File.GetAccessControl(path);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-1-0"),
            FileSystemRights.WriteData, AccessControlType.Allow));
        File.SetAccessControl(path, security);
    }

    private static void TamperDirectoryAcl(string path)
    {
        DirectorySecurity security = Directory.GetAccessControl(path);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-1-0"),
            FileSystemRights.CreateFiles | FileSystemRights.ChangePermissions, AccessControlType.Allow));
        Directory.SetAccessControl(path, security);
    }

#if !K5_CUSTODY_BASELINE
    private static void NativeDirectoryIdentityAbi()
    {
        Type identity = typeof(Custody.CodeAdmissionScope).GetNestedType("DirectoryIdentity",
            System.Reflection.BindingFlags.NonPublic);
        Require(identity != null && Marshal.SizeOf(identity) == 52);
    }

    private static void CachedDirectoryRename()
    {
        string directory = Path.Combine(root, "samples", "d00");
        string replacement = directory + "-moved";
        using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
        {
            currentCase = "rename_pin_admission";
            scope.Admit(Path.Combine(directory, "f0000.bin"));
            currentCase = "rename_attempt_while_pinned";
            Refused(delegate { Directory.Move(directory, replacement); });
            currentCase = "rename_original_namespace_unchanged";
            Require(Directory.Exists(directory) && !Directory.Exists(replacement));
            currentCase = "rename_remaining_leaf_admission";
            scope.Admit(Path.Combine(directory, "f0024.bin"));
            currentCase = "rename_complete_phase";
            scope.Complete();
            currentCase = "rename_completed_scope_refuses_reuse";
            Refused(delegate { scope.Admit(directory); });
        }
        // No leaked directory handle may outlive the verification scope.
        currentCase = "rename_after_scope_disposal";
        Directory.Move(directory, replacement);
        currentCase = "rename_restore_after_scope_disposal";
        Directory.Move(replacement, directory);
    }

    private static void CachedDirectoryAcl()
    {
        string directory = Path.Combine(root, "samples", "d00");
        try
        {
            using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
            {
                scope.Admit(Path.Combine(directory, "f0000.bin"));
                TamperDirectoryAcl(directory);
                Refused(scope.Complete);
            }
        }
        finally { Directory.SetAccessControl(directory, CodeDirectorySecurity()); }
    }

    private static void FreshScopeDoesNotReuseAdmission()
    {
        string directory = Path.Combine(root, "samples", "d00");
        using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
        { scope.Admit(directory); scope.Complete(); }
        try
        {
            TamperDirectoryAcl(directory);
            using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
                Refused(delegate { scope.Admit(directory); });
        }
        finally { Directory.SetAccessControl(directory, CodeDirectorySecurity()); }
    }

    private static byte[] JunctionBuffer(string target)
    {
        byte[] substitute = Encoding.Unicode.GetBytes("\\??\\" + target);
        byte[] display = Encoding.Unicode.GetBytes(target);
        byte[] data = new byte[16 + substitute.Length + 2 + display.Length + 2];
        Array.Copy(BitConverter.GetBytes(0xA0000003u), 0, data, 0, 4);
        Array.Copy(BitConverter.GetBytes((ushort)(data.Length - 8)), 0, data, 4, 2);
        Array.Copy(BitConverter.GetBytes((ushort)substitute.Length), 0, data, 10, 2);
        Array.Copy(BitConverter.GetBytes((ushort)(substitute.Length + 2)), 0, data, 12, 2);
        Array.Copy(BitConverter.GetBytes((ushort)display.Length), 0, data, 14, 2);
        Array.Copy(substitute, 0, data, 16, substitute.Length);
        Array.Copy(display, 0, data, 18 + substitute.Length, display.Length);
        return data;
    }

    private static bool SetJunction(string directory, string target, out int error)
    {
        using (SafeFileHandle handle = CreateFile(directory, 0x40000000u, 3, IntPtr.Zero,
            3, 0x02200000u, IntPtr.Zero))
        {
            if (handle == null || handle.IsInvalid) { error = Marshal.GetLastWin32Error(); return false; }
            byte[] buffer = JunctionBuffer(target); int returned;
            bool changed = DeviceIoControl(handle, 0x000900A4u, buffer, buffer.Length,
                IntPtr.Zero, 0, out returned, IntPtr.Zero);
            error = changed ? 0 : Marshal.GetLastWin32Error();
            return changed;
        }
    }

    private static void DeleteJunction(string directory)
    {
        using (SafeFileHandle handle = CreateFile(directory, 0x40000000u, 3, IntPtr.Zero,
            3, 0x02200000u, IntPtr.Zero))
        {
            Require(handle != null && !handle.IsInvalid);
            byte[] buffer = new byte[8];
            Array.Copy(BitConverter.GetBytes(0xA0000003u), buffer, 4);
            int returned;
            if (!DeviceIoControl(handle, 0x000900ACu, buffer, buffer.Length,
                IntPtr.Zero, 0, out returned, IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    private static void CachedDirectoryReparse()
    {
        string directory = Path.Combine(root, "empty-reparse-probe");
        CreateOwnedDirectory(directory);
        bool changed = false;
        try
        {
            using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
            {
                scope.Admit(directory);
                int error;
                changed = SetJunction(directory, outside, out error);
                if (changed)
                {
                    Observations["immediate_reparse"] = "mutated_and_refused";
                    Require((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0);
                    Refused(scope.Complete);
                }
                else
                {
                    Require(error == 5 || error == 32 || error == 145);
                    Observations["immediate_reparse"] = "blocked_by_windows_" + error;
                    Require((File.GetAttributes(directory) & FileAttributes.ReparsePoint) == 0);
                    scope.Complete();
                }
            }
            Require(File.ReadAllText(Path.Combine(outside, "witness.bin")) == "outside witness unchanged");
        }
        finally
        {
            // Remove only our directory link, never traverse its target.
            if (changed) Directory.Delete(directory, false);
            else if (Directory.Exists(directory)) Directory.Delete(directory, false);
        }
    }

    private static void CachedGrandparentReparse()
    {
        string outer = Path.Combine(root, "reparse-grandparent");
        string inner = Path.Combine(outer, "inside");
        string leaf = Path.Combine(inner, "leaf.bin");
        WriteFile(leaf, Encoding.ASCII.GetBytes("ordinary cached descendant"));
        WriteFile(Path.Combine(outside, "inside", "leaf.bin"), Encoding.ASCII.GetBytes("outside descendant"));
        bool changed = false;
        try
        {
            using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
            {
                scope.Admit(leaf);
                int error;
                changed = SetJunction(outer, outside, out error);
                if (changed)
                {
                    Observations["grandparent_reparse"] = "mutated_and_refused";
                    Refused(delegate { Custody.AdmitCode(leaf, root); });
                    Refused(delegate { scope.Admit(leaf); });
                    Refused(scope.Complete);
                }
                else
                {
                    Require(error == 5 || error == 32 || error == 145);
                    Observations["grandparent_reparse"] = "blocked_by_windows_" + error;
                    scope.Admit(leaf);
                    scope.Complete();
                }
            }
        }
        finally
        {
            if (changed) DeleteJunction(outer);
            Directory.Delete(outer, true);
            Directory.Delete(Path.Combine(outside, "inside"), true);
        }
    }

    private static void EveryLeafStillAdmitted()
    {
        string leaf = Path.Combine(root, "samples", "d00", "f0024.bin");
        try
        {
            using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
            {
                scope.Admit(Path.Combine(root, "samples", "d00", "f0000.bin"));
                TamperLeafAcl(leaf);
                Refused(delegate { scope.Admit(leaf); });
            }
        }
        finally { File.SetAccessControl(leaf, CodeFileSecurity()); }
    }

    private static void StagingPolicyDoesNotTransfer()
    {
        string leaf = Path.Combine(root, "samples", "d00", "f0024.bin");
        try
        {
            FileSecurity setupOwned = CodeFileSecurity();
            setupOwned.SetOwner(WindowsIdentity.GetCurrent().User);
            File.SetAccessControl(leaf, setupOwned);
            using (Custody.CodeAdmissionScope strict = new Custody.CodeAdmissionScope(root, false))
                Refused(delegate { strict.Admit(leaf); });
            using (Custody.CodeAdmissionScope staging = new Custody.CodeAdmissionScope(root, true))
            { staging.Admit(leaf); staging.Complete(); }
            using (Custody.CodeAdmissionScope strict = new Custody.CodeAdmissionScope(root, false))
                Refused(delegate { strict.Admit(leaf); });
        }
        finally { File.SetAccessControl(leaf, CodeFileSecurity()); }
    }

    private static void DisposedScopeCannotBeReused()
    {
        Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false);
        scope.Admit(root);
        scope.Dispose();
        Refused(delegate { scope.Admit(root); });
        Refused(scope.Complete);
    }

    private static void OrdinaryCaseAliasRetainsFileIdentity()
    {
        using (Custody.CodeAdmissionScope scope = new Custody.CodeAdmissionScope(root, false))
        {
            scope.Admit(Path.Combine(root, "workers", "mediamtx.exe"));
            scope.Admit(Path.Combine(root, "WORKERS", "MEDIAMTX.EXE"));
            scope.Complete();
        }
    }
#endif

    private static void FullManifestHashStillRequired()
    {
        string path = Path.Combine(root, "workers", "mediamtx.exe");
        byte[] before = File.ReadAllBytes(path);
        try
        {
            File.WriteAllBytes(path, Encoding.ASCII.GetBytes("changed admitted bytes"));
            Refused(delegate { Custody.VerifyPayload(root); });
        }
        finally { File.WriteAllBytes(path, before); }
        Custody.VerifyPayload(root);
    }

    private static void FullInventoryStillRequired()
    {
        string extra = Path.Combine(root, "unexpected.bin");
        WriteFile(extra, Encoding.ASCII.GetBytes("undeclared content"));
        try { Refused(delegate { Custody.VerifyPayload(root); }); }
        finally { File.Delete(extra); }
        Custody.VerifyPayload(root);
    }

    private static int Main(string[] arguments)
    {
        bool rootOwned = false, outsideOwned = false;
        try
        {
            Require(Environment.OSVersion.Platform == PlatformID.Win32NT && IntPtr.Size == 8);
            Require(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
            Require(arguments.Length == 2 && Int32.TryParse(arguments[1], out runs) && runs == 3);
            manifest = File.ReadAllBytes(arguments[0]);
            Require(manifest.Length < 1024 * 1024 && Custody.Sha256(manifest) == PayloadIdentity.ManifestSha256);
            string parent = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            root = Path.Combine(parent, "K5-custody-component-" + Guid.NewGuid().ToString("N"));
            outside = Path.Combine(parent, "K5-custody-witness-" + Guid.NewGuid().ToString("N"));
            CreateOwnedDirectory(root); rootOwned = true;
            CreateOwnedDirectory(outside); outsideOwned = true;
            Populate();
            Case("full_ordinary_payload", delegate { Custody.VerifyPayload(root); });
            Case("leaf_content_hash_required", FullManifestHashStillRequired);
            Case("full_tree_inventory_required", FullInventoryStillRequired);
#if !K5_CUSTODY_BASELINE
            Case("native_directory_identity_abi_52_bytes", NativeDirectoryIdentityAbi);
            Case("cached_directory_rename_blocked_and_handles_released", CachedDirectoryRename);
            Case("cached_directory_acl_change_refused", CachedDirectoryAcl);
            Case("fresh_scope_rechecks_directory_acl", FreshScopeDoesNotReuseAdmission);
            Case("cached_directory_reparse_change_refused", CachedDirectoryReparse);
            Case("cached_grandparent_reparse_cannot_redirect_leaf", CachedGrandparentReparse);
            Case("every_leaf_acl_still_checked", EveryLeafStillAdmitted);
            Case("staging_policy_never_transfers_to_strict_scope", StagingPolicyDoesNotTransfer);
            Case("disposed_scope_cannot_be_reused", DisposedScopeCannotBeReused);
            Case("ordinary_case_alias_preserves_directory_identity", OrdinaryCaseAliasRetainsFileIdentity);
#endif
            for (int index = 0; index < runs; index++)
                Case("verify_payload_repeat_" + index, delegate { Custody.VerifyPayload(root); });
            Require(File.ReadAllText(Path.Combine(outside, "witness.bin")) == "outside witness unchanged");
            currentCase = "owned_cleanup";
            RemoveOwnedTree(root); rootOwned = false;
            RemoveOwnedTree(outside); outsideOwned = false;
            Console.WriteLine(Json.Serialize(new Dictionary<string, object> {
                { "schema_version", 1 }, { "component_only", true }, { "beta_qualified", false },
                { "native_windows", true }, { "passed", true }, { "owned_cleanup", true },
                { "cases", Results }, { "observations", Observations } }));
            return 0;
        }
        catch (Exception error)
        {
            bool cleaned = true;
            try { if (rootOwned) RemoveOwnedTree(root); } catch { cleaned = false; }
            try { if (outsideOwned) RemoveOwnedTree(outside); } catch { cleaned = false; }
            Console.WriteLine(Json.Serialize(new Dictionary<string, object> {
                { "schema_version", 1 }, { "component_only", true }, { "beta_qualified", false },
                { "native_windows", true }, { "passed", false }, { "owned_cleanup", cleaned },
                { "failure_kind", error.GetType().Name }, { "stage", currentCase }, { "cases", Results } }));
            return 1;
        }
    }
}
