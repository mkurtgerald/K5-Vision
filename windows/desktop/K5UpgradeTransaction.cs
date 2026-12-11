using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace K5VisionDesktop
{
    internal static partial class ServiceInstallation
    {
        // This protocol supports the unchanged 5247-family site format. A future
        // incompatible profile migration must use a new compatibility number.
        private const int UpgradeProfileFormat = 1;
        private const string UpgradeOperationMutex = "Global\\K5VisionUpgradeOperation";
        private const string UninstallKey = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{B495C557-C6B7-4DF6-B0B8-4D2A16E940F8}_is1";
        private const long SiteSnapshotMaximum = 1024L * 1024 * 1024;
        private static readonly System.Web.Script.Serialization.JavaScriptSerializer UpgradeJson =
            new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = 32 * 1024 * 1024, RecursionLimit = 64 };
        private static string UpgradeRoot { get { return Path.Combine(Path.GetDirectoryName(InstallRoot), "K5 Vision Upgrade State"); } }
        private static string UpgradeJournal { get { return Path.Combine(UpgradeRoot, "pending.json"); } }
        private static string UpgradeCommitted { get { return Path.Combine(UpgradeRoot, "committed.json"); } }
        private static string UpgradePrevious { get { return Path.Combine(UpgradeRoot, "previous"); } }
        private static string UpgradeSite { get { return Path.Combine(UpgradeRoot, "site"); } }
        private static string UpgradeFailed { get { return Path.Combine(UpgradeRoot, "failed"); } }
        private static string UpgradeGuard { get { return Path.Combine(UpgradeRoot, "K5VisionUpgradeGuard.exe"); } }
        private static string UpgradeActor { get { return Path.Combine(UpgradeRoot, "actor.json"); } }

        private sealed class UpgradeReadEntry : IDisposable
        {
            internal readonly bool Directory;
            internal readonly Microsoft.Win32.SafeHandles.SafeFileHandle Handle;
            internal readonly FileStream Content;
            internal UpgradeReadEntry(string path, string relative)
            {
                // A loaded launcher/recovery image must never be opened with
                // MAXIMUM_ALLOWED: that includes writes denied by image maps.
                Handle = CreateFile(path, 0x80020000u, 1, IntPtr.Zero, 3, 0x02200000u, IntPtr.Zero);
                try
                {
                    RequireWin32(Handle != null && !Handle.IsInvalid);
                    FileIdentity identity; RequireWin32(GetFileInformationByHandle(Handle, out identity));
                    Require(GetFileType(Handle) == 1 && (identity.Attributes & 0x400u) == 0);
                    Directory = (identity.Attributes & 0x10u) != 0;
                    if (!Directory) { Require(identity.Links == 1); Content = new FileStream(Handle, FileAccess.Read, 65536, false); }
                }
                catch { Handle.Dispose(); throw; }
            }
            public void Dispose() { if (Content != null) Content.Dispose(); if (Handle != null) Handle.Dispose(); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UpgradeBasicProcess
        {
            internal IntPtr Reserved1, Peb, Reserved2, Reserved3, Id, Parent;
        }
        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(IntPtr process, int kind, ref UpgradeBasicProcess value, int size, out int returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);
        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode,
            ExactSpelling = true, SetLastError = true)]
        private static extern bool UpgradeQueryProcessImage(IntPtr process, uint flags, StringBuilder path, ref uint size);
        [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", ExactSpelling = true, SetLastError = true)]
        private static extern bool UpgradeGetTokenInformation(IntPtr token, int kind, IntPtr buffer, int size, out int needed);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryServiceConfig2(IntPtr service, int kind, IntPtr buffer, int size, out int needed);
        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ChangeServiceConfig2Raw(IntPtr service, int kind, IntPtr buffer);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceObjectSecurity(IntPtr service, uint information, byte[] buffer, int size, out int needed);

        private sealed class UpgradeOperationLease : IDisposable
        {
            private readonly Mutex mutex;
            private bool owned;
            internal UpgradeOperationLease()
            {
                MutexSecurity security = new MutexSecurity();
                security.SetSecurityDescriptorSddlForm("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
                bool created;
                mutex = new Mutex(false, UpgradeOperationMutex, out created, security);
                try { owned = mutex.WaitOne(120000); }
                catch (AbandonedMutexException) { owned = true; }
                Require(owned);
            }
            public void Dispose() { if (owned) { owned = false; mutex.ReleaseMutex(); } mutex.Dispose(); }
        }

        private static DirectorySecurity UpgradeDirectorySecurity()
        {
            DirectorySecurity security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
            return security;
        }
        private static FileSecurity UpgradeFileSecurity()
        {
            FileSecurity security = new FileSecurity();
            security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");
            return security;
        }
        private static void AdmitUpgradeRoot(bool create)
        {
            string root = Custody.OrdinaryAbsolute(UpgradeRoot);
            Custody.AdmitCode(Path.GetDirectoryName(root), root);
            if (!Directory.Exists(root))
            {
                Require(create && !File.Exists(root));
                Directory.CreateDirectory(root, UpgradeDirectorySecurity());
            }
            Custody.AdmitCode(root, root);
            DirectorySecurity security = Directory.GetAccessControl(root, AccessControlSections.Access | AccessControlSections.Owner);
            Require(security.AreAccessRulesProtected);
            string owner = security.GetOwner(typeof(SecurityIdentifier)).Value;
            Require(owner == "S-1-5-18" || owner == "S-1-5-32-544");
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow)
                    Require(rule.IdentityReference.Value == "S-1-5-18" || rule.IdentityReference.Value == "S-1-5-32-544");
        }
        private static Dictionary<string, object> UpgradeRead(string path)
        {
            Custody.AdmitCode(path, UpgradeRoot);
            using (UpgradeReadEntry entry = new UpgradeReadEntry(path, ""))
            {
                Require(!entry.Directory && entry.Content.Length > 0 && entry.Content.Length <= 32 * 1024 * 1024);
                using (StreamReader reader = new StreamReader(entry.Content, new UTF8Encoding(false, true), false, 65536, true))
                {
                    Dictionary<string, object> value = UpgradeJson.Deserialize<Dictionary<string, object>>(reader.ReadToEnd());
                    if (String.Equals(path, UpgradeJournal, StringComparison.OrdinalIgnoreCase))
                    {
                        Require(value.Count == 3 && Convert.ToInt32(value["schema_version"]) == 1 &&
                            value["payload_json"] is string && value["sha256"] is string);
                        byte[] payload = new UTF8Encoding(false, true).GetBytes((string)value["payload_json"]);
                        Require(payload.Length <= 16 * 1024 * 1024 && Custody.Sha256(payload) == (string)value["sha256"]);
                        return UpgradeJson.Deserialize<Dictionary<string, object>>((string)value["payload_json"]);
                    }
                    return value;
                }
            }
        }
        private static void UpgradeWrite(string path, Dictionary<string, object> value)
        {
            byte[] bytes = new UTF8Encoding(false, true).GetBytes(UpgradeJson.Serialize(value));
            Require(bytes.Length <= 16 * 1024 * 1024);
            if (String.Equals(path, UpgradeJournal, StringComparison.OrdinalIgnoreCase))
                bytes = new UTF8Encoding(false, true).GetBytes(UpgradeJson.Serialize(new Dictionary<string, object> {
                    { "schema_version", 1 }, { "payload_json", new UTF8Encoding(false, true).GetString(bytes) }, { "sha256", Custody.Sha256(bytes) } }));
            Require(bytes.Length <= 32 * 1024 * 1024);
            string staging = Path.Combine(UpgradeRoot, ".pending-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (FileStream stream = new FileStream(staging, FileMode.CreateNew, FileSystemRights.Write,
                    FileShare.None, 65536, FileOptions.WriteThrough, UpgradeFileSecurity()))
                { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
                if (File.Exists(path)) { Custody.AdmitCode(path, UpgradeRoot); File.Replace(staging, path, null); }
                else File.Move(staging, path);
            }
            finally { if (File.Exists(staging)) File.Delete(staging); }
        }
        private static string UpgradeHash(FileStream stream)
        {
            stream.Position = 0;
            using (System.Security.Cryptography.SHA256 hash = System.Security.Cryptography.SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
        }
        private static string UpgradeHash(string path)
        {
            using (UpgradeReadEntry entry = new UpgradeReadEntry(path, "")) { Require(!entry.Directory); return UpgradeHash(entry.Content); }
        }
        internal static bool UpgradeValidRelative(string path, bool allowRoot)
        {
            if (path == null || path.Length > 4096) return false;
            if (path.Length == 0) return allowRoot;
            foreach (string part in path.Split('/'))
            {
                if (part.Length == 0 || part == "." || part == ".." || part.EndsWith(".") || part.EndsWith(" ")) return false;
                foreach (char character in part)
                    if (character < 32 || "<>:\"\\|?*".IndexOf(character) >= 0) return false;
                string device = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
                if (device == "CON" || device == "PRN" || device == "AUX" || device == "NUL" ||
                    device == "CLOCK$" || device == "CONIN$" || device == "CONOUT$") return false;
                if (device.Length == 4 && (device.StartsWith("COM", StringComparison.Ordinal) || device.StartsWith("LPT", StringComparison.Ordinal)) &&
                    "0123456789\u00b9\u00b2\u00b3".IndexOf(device[3]) >= 0) return false;
            }
            return true;
        }
        private static string UpgradeRelative(string path, string root)
        {
            string relative = path.Length == root.Length ? "" : path.Substring(root.Length + 1).Replace('\\', '/');
            Require(UpgradeValidRelative(relative, true));
            return relative;
        }
        private static bool UpgradeMedia(string relative)
        {
            return String.Equals(relative, "recordings", StringComparison.OrdinalIgnoreCase) || relative.StartsWith("recordings/", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(relative, "exports", StringComparison.OrdinalIgnoreCase) || relative.StartsWith("exports/", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(relative, "identity/exports", StringComparison.OrdinalIgnoreCase) || relative.StartsWith("identity/exports/", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(relative, ".migration", StringComparison.OrdinalIgnoreCase) || relative.StartsWith(".migration/", StringComparison.OrdinalIgnoreCase);
        }
        private static void UpgradeAdmitStableMigration()
        {
            string parent = Path.Combine(DataRoot, ".migration");
            if (!Directory.Exists(parent)) return;
            Custody.AdmitMigrationData(parent);
            foreach (string stage in Directory.GetFileSystemEntries(parent))
            {
                Custody.AdmitMigrationData(stage);
                if (String.Equals(Path.GetFileName(stage), "target.lock", StringComparison.Ordinal))
                { using (UpgradeReadEntry pin = new UpgradeReadEntry(stage, "target.lock")) Require(!pin.Directory); continue; }
                Guid identifier;
                Require(Directory.Exists(stage) && Guid.TryParseExact(Path.GetFileName(stage), "D", out identifier));
                string path = Path.Combine(stage, "target-state.json"); Custody.AdmitMigrationData(path);
                Dictionary<string, object> state = Json.Parse(File.ReadAllText(path, new UTF8Encoding(false, true)));
                string phase = state["phase"] as string;
                Require(phase == "committed" || phase == "rolled_back");
            }
        }
        private static void UpgradeInventory(string directory, string root, bool site,
            List<Dictionary<string, object>> rows, ref long total, string stagingOwner = null)
        {
            string relative = UpgradeRelative(directory, root);
            if (site && UpgradeMedia(relative)) return;
            if (site) Custody.AdmitMigrationData(directory);
            else if (stagingOwner != null) Custody.AdmitUpgradeStagingCode(directory, root, stagingOwner);
            else Custody.AdmitCode(directory, root);
            using (UpgradeReadEntry entry = new UpgradeReadEntry(directory, relative))
            {
                Require(entry.Directory);
                FileIdentity identity; RequireWin32(GetFileInformationByHandle(entry.Handle, out identity));
                rows.Add(new Dictionary<string, object> { { "path", relative }, { "directory", true },
                    { "volume", identity.Volume.ToString(CultureInfo.InvariantCulture) },
                    { "index", (((ulong)identity.IndexHigh << 32) | identity.IndexLow).ToString(CultureInfo.InvariantCulture) },
                    { "security", Directory.GetAccessControl(directory, AccessControlSections.Access | AccessControlSections.Owner)
                        .GetSecurityDescriptorSddlForm(AccessControlSections.Access | AccessControlSections.Owner) } });
                foreach (string path in Directory.GetFileSystemEntries(directory))
                {
                    Require(rows.Count < 32768);
                    string child = UpgradeRelative(path, root);
                    if (site && UpgradeMedia(child)) continue;
                    if (site) Custody.AdmitMigrationData(path);
                    else if (stagingOwner != null) Custody.AdmitUpgradeStagingCode(path, root, stagingOwner);
                    else Custody.AdmitCode(path, root);
                    using (UpgradeReadEntry item = new UpgradeReadEntry(path, child))
                    {
                        if (item.Directory) { }
                        else
                        {
                            RequireWin32(GetFileInformationByHandle(item.Handle, out identity));
                            total = checked(total + item.Content.Length);
                            Require(!site || total <= SiteSnapshotMaximum);
                            rows.Add(new Dictionary<string, object> { { "path", child }, { "directory", false },
                                { "bytes", item.Content.Length }, { "sha256", UpgradeHash(item.Content) },
                                { "volume", identity.Volume.ToString(CultureInfo.InvariantCulture) },
                                { "index", (((ulong)identity.IndexHigh << 32) | identity.IndexLow).ToString(CultureInfo.InvariantCulture) },
                                { "security", File.GetAccessControl(path, AccessControlSections.Access | AccessControlSections.Owner)
                                    .GetSecurityDescriptorSddlForm(AccessControlSections.Access | AccessControlSections.Owner) } });
                            continue;
                        }
                    }
                    UpgradeInventory(path, root, site, rows, ref total, stagingOwner);
                }
            }
        }
        private static List<Dictionary<string, object>> UpgradeInventory(string root, bool site, string stagingOwner = null)
        {
            List<Dictionary<string, object>> rows = new List<Dictionary<string, object>>(); long total = 0;
            UpgradeInventory(root, root, site, rows, ref total, stagingOwner);
            rows.Sort((left, right) => StringComparer.Ordinal.Compare((string)left["path"], (string)right["path"]));
            return rows;
        }
        private static List<Dictionary<string, object>> UpgradeRows(object value)
        {
            List<Dictionary<string, object>> result = new List<Dictionary<string, object>>();
            foreach (object item in (IEnumerable)value) { Require(result.Count < 32768); result.Add((Dictionary<string, object>)item); }
            return result;
        }
        private static List<Dictionary<string, object>> UpgradeInventoryRows(object value)
        {
            List<Dictionary<string, object>> rows = UpgradeRows(value);
            HashSet<string> paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Dictionary<string, object> row in rows)
            {
                Require(row.ContainsKey("path") && row["path"] is string && row.ContainsKey("directory") && row["directory"] is bool);
                string path = (string)row["path"];
                Require(UpgradeValidRelative(path, (bool)row["directory"]) && paths.Add(path));
                Require(row.Count == ((bool)row["directory"] ? 5 : 7) && row["volume"] is string && row["index"] is string && row["security"] is string);
                uint volume; ulong index;
                Require(UInt32.TryParse((string)row["volume"], NumberStyles.None, CultureInfo.InvariantCulture, out volume) &&
                    UInt64.TryParse((string)row["index"], NumberStyles.None, CultureInfo.InvariantCulture, out index) && index != 0);
                Require(((string)row["security"]).Length <= 32768);
                new RawSecurityDescriptor((string)row["security"]);
                if (!(bool)row["directory"])
                {
                    string hash = row["sha256"] as string;
                    Require(hash != null && hash.Length == 64 && Array.TrueForAll(hash.ToCharArray(), character =>
                        (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) &&
                        (row["bytes"] is int || row["bytes"] is long || row["bytes"] is uint || row["bytes"] is ulong) &&
                        Convert.ToInt64(row["bytes"]) >= 0 && Convert.ToInt64(row["bytes"]) <= 8L * 1024 * 1024 * 1024);
                }
            }
            Require(paths.Contains(""));
            rows.Sort((left, right) => StringComparer.Ordinal.Compare((string)left["path"], (string)right["path"]));
            return rows;
        }
        private static void UpgradeVerify(string root, object expectedValue, bool site, bool identities)
        {
            List<Dictionary<string, object>> expected = UpgradeInventoryRows(expectedValue), actual = UpgradeInventory(root, site);
            Require(expected.Count == actual.Count);
            for (int index = 0; index < expected.Count; index++)
            {
                Dictionary<string, object> left = expected[index], right = actual[index];
                Require((string)left["path"] == (string)right["path"] && (bool)left["directory"] == (bool)right["directory"] &&
                    (string)left["security"] == (string)right["security"]);
                if (!(bool)left["directory"])
                    Require(Convert.ToInt64(left["bytes"]) == Convert.ToInt64(right["bytes"]) && (string)left["sha256"] == (string)right["sha256"]);
                if (identities || (site && (bool)left["directory"]))
                    Require((string)left["volume"] == (string)right["volume"] && (string)left["index"] == (string)right["index"]);
            }
        }
        private static void UpgradeVerifyCleanupRemainder(string root, object expectedValue)
        {
            Dictionary<string, Dictionary<string, object>> expected = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            foreach (Dictionary<string, object> row in UpgradeInventoryRows(expectedValue)) expected.Add((string)row["path"], row);
            foreach (Dictionary<string, object> actual in UpgradeInventory(root, false))
            {
                Dictionary<string, object> prior; Require(expected.TryGetValue((string)actual["path"], out prior));
                Require((bool)actual["directory"] == (bool)prior["directory"] && (string)actual["volume"] == (string)prior["volume"] &&
                    (string)actual["index"] == (string)prior["index"] && (string)actual["security"] == (string)prior["security"]);
                if (!(bool)actual["directory"]) Require(Convert.ToInt64(actual["bytes"]) == Convert.ToInt64(prior["bytes"]) &&
                    (string)actual["sha256"] == (string)prior["sha256"]);
            }
        }
        private static Dictionary<string, object> UpgradePriorIdentity(string root)
        {
            string manifest = UpgradeHash(Path.Combine(root, "payload-manifest.json"));
            string launcher = UpgradeHash(Path.Combine(root, "K5Vision.exe"));
            Dictionary<string, object> identity = null;
            if (File.Exists(UpgradeCommitted))
            {
                Dictionary<string, object> committed = UpgradeRead(UpgradeCommitted);
                if (committed["profile_format"] is int && (int)committed["profile_format"] == UpgradeProfileFormat &&
                    (string)committed["manifest_sha256"] == manifest && (string)committed["launcher_sha256"] == launcher) identity = committed;
            }
            if (identity == null && UpgradeProfileFormat == 1 && manifest == "d40ab7e9c4dba36a85004914ffbd5012176d38479baa3a2022a0ef5249e1b9eb" &&
                launcher == "cd581505bff6d9cf93bc14fab049a0dfc9278786598e44c4e7a927dd17833d28")
                identity = new Dictionary<string, object> { { "profile_format", 1 },
                    { "head_sha", "5247fd96b827129c010bfcf1e924824535f4d1c2" }, { "manifest_sha256", manifest }, { "launcher_sha256", launcher } };
            Require(identity != null);
            Dictionary<string, object> payload = Json.Parse(File.ReadAllText(Path.Combine(root, "payload-manifest.json"), new UTF8Encoding(false, true)));
            Require(Convert.ToInt32(payload["schema_version"]) == 1 && (string)payload["head_sha"] == (string)identity["head_sha"]);
            Dictionary<string, Dictionary<string, object>> files = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);
            foreach (object value in (IEnumerable)payload["files"])
            {
                Dictionary<string, object> file = (Dictionary<string, object>)value; string path = (string)file["path"];
                Require(UpgradeValidRelative(path, false)); files.Add(path, file);
            }
            List<Dictionary<string, object>> inventory = UpgradeInventory(root, false);
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Dictionary<string, object> row in inventory)
            {
                if ((bool)row["directory"]) continue;
                string path = (string)row["path"]; seen.Add(path);
                if (files.ContainsKey(path)) Require(Convert.ToInt64(row["bytes"]) == Convert.ToInt64(files[path]["bytes"]) &&
                    (string)row["sha256"] == (string)files[path]["sha256"]);
                else Require(path == "K5Vision.exe" || path == "payload-manifest.json" || path == "unins000.exe" || path == "unins000.dat" || path == "unins000.msg");
            }
            foreach (string path in files.Keys) Require(seen.Contains(path));
            Require(seen.Contains("unins000.exe") && seen.Contains("unins000.dat"));
            identity["inventory"] = inventory;
            return identity;
        }

        private static Dictionary<string, object> UpgradeRegistrySnapshot()
        {
            refusalPhase = RefusalPhase.UpgradeRegistrySnapshot;
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = machine.OpenSubKey(UninstallKey, false))
            {
                Dictionary<string, object> result = new Dictionary<string, object> { { "present", key != null } };
                if (key == null) return result;
                Require(key.SubKeyCount == 0 && key.ValueCount <= 256);
                List<Dictionary<string, object>> values = new List<Dictionary<string, object>>();
                string[] names = key.GetValueNames(); Array.Sort(names, StringComparer.Ordinal);
                foreach (string name in names)
                {
                    RegistryValueKind kind = key.GetValueKind(name); object value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    Require(value != null && name.Length <= 4096);
                    if (kind == RegistryValueKind.Binary || kind == RegistryValueKind.None) value = Convert.ToBase64String((byte[])value);
                    else if (kind == RegistryValueKind.DWord || kind == RegistryValueKind.QWord) value = Convert.ToString(value, CultureInfo.InvariantCulture);
                    else Require(kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString || kind == RegistryValueKind.MultiString);
                    values.Add(new Dictionary<string, object> { { "name", name }, { "kind", (int)kind }, { "value", value } });
                }
                result["values"] = values;
                result["security"] = key.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group)
                    .GetSecurityDescriptorSddlForm(AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group);
                return result;
            }
        }
        private static void UpgradeRegistryRestore(Dictionary<string, object> snapshot)
        {
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                using (RegistryKey existing = machine.OpenSubKey(UninstallKey, false))
                    if (existing != null) Require(existing.SubKeyCount == 0);
                if (!(bool)snapshot["present"]) { machine.DeleteSubKeyTree(UninstallKey, false); return; }
                using (RegistryKey key = machine.CreateSubKey(UninstallKey, RegistryKeyPermissionCheck.ReadWriteSubTree))
                {
                    foreach (string name in key.GetValueNames()) key.DeleteValue(name, false);
                    foreach (object item in (IEnumerable)snapshot["values"])
                    {
                        Dictionary<string, object> row = (Dictionary<string, object>)item;
                        RegistryValueKind kind = (RegistryValueKind)Convert.ToInt32(row["kind"]); object value = row["value"];
                        if (kind == RegistryValueKind.Binary || kind == RegistryValueKind.None) value = Convert.FromBase64String((string)value);
                        else if (kind == RegistryValueKind.DWord) value = Int32.Parse((string)value, CultureInfo.InvariantCulture);
                        else if (kind == RegistryValueKind.QWord) value = Int64.Parse((string)value, CultureInfo.InvariantCulture);
                        else if (kind == RegistryValueKind.MultiString)
                        { List<string> strings = new List<string>(); foreach (object text in (IEnumerable)value) strings.Add((string)text); value = strings.ToArray(); }
                        key.SetValue((string)row["name"], value, kind);
                    }
                    RegistrySecurity security = new RegistrySecurity(); security.SetSecurityDescriptorSddlForm((string)snapshot["security"],
                        AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group);
                    using (UpgradeRegistryPrivilege privilege = new UpgradeRegistryPrivilege()) key.SetAccessControl(security);
                    key.Flush();
                }
            }
        }

        private static string UpgradeMultiString(IntPtr pointer)
        {
            if (pointer == IntPtr.Zero) return null;
            StringBuilder result = new StringBuilder(); int offset = 0;
            while (offset < 32768)
            {
                string item = Marshal.PtrToStringUni(IntPtr.Add(pointer, offset)); Require(item != null);
                result.Append(item); result.Append('\0'); offset += checked((item.Length + 1) * 2);
                if (item.Length == 0) return result.ToString();
            }
            throw new InvalidOperationException();
        }
        private static IntPtr UpgradeServiceExtra(IntPtr service, int kind)
        {
            int needed; QueryServiceConfig2(service, kind, IntPtr.Zero, 0, out needed); Require(needed > 0 && needed <= 65536);
            IntPtr buffer = Marshal.AllocHGlobal(needed);
            try { RequireWin32(QueryServiceConfig2(service, kind, buffer, needed, out needed)); return buffer; }
            catch { Marshal.FreeHGlobal(buffer); throw; }
        }
        private static Dictionary<string, object> UpgradeServiceSnapshot()
        {
            refusalPhase = RefusalPhase.UpgradeServiceSnapshot;
            IntPtr manager = IntPtr.Zero, service = IntPtr.Zero, buffer = IntPtr.Zero;
            try
            {
                manager = OpenSCManager(null, null, 1); RequireWin32(manager != IntPtr.Zero);
                service = OpenService(manager, Name, QueryConfig | QueryStatus | ReadControl);
                if (service == IntPtr.Zero) { Require(Marshal.GetLastWin32Error() == MissingService); return new Dictionary<string, object> { { "present", false } }; }
                AdmitConfiguration(service, InstallRoot);
                int needed; QueryServiceConfig(service, IntPtr.Zero, 0, out needed); Require(needed > 0 && needed <= 32768);
                buffer = Marshal.AllocHGlobal(needed); RequireWin32(QueryServiceConfig(service, buffer, needed, out needed));
                Configuration config = (Configuration)Marshal.PtrToStructure(buffer, typeof(Configuration));
                Dictionary<string, object> result = new Dictionary<string, object> { { "present", true },
                    { "running", Status(service).State != 1 }, { "start", config.StartType }, { "error", config.ErrorControl },
                    { "binary", Marshal.PtrToStringUni(config.Binary) }, { "account", Marshal.PtrToStringUni(config.Account) },
                    { "display", Marshal.PtrToStringUni(config.Display) }, { "group", Marshal.PtrToStringUni(config.Group) },
                    { "dependencies", UpgradeMultiString(config.Dependencies) } };
                Marshal.FreeHGlobal(buffer); buffer = IntPtr.Zero;
                foreach (int kind in new[] { 3, 4, 5 })
                {
                    buffer = UpgradeServiceExtra(service, kind); result["flag" + kind] = Marshal.ReadInt32(buffer);
                    Marshal.FreeHGlobal(buffer); buffer = IntPtr.Zero;
                }
                buffer = UpgradeServiceExtra(service, 1); result["description"] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer));
                Marshal.FreeHGlobal(buffer); buffer = UpgradeServiceExtra(service, 2);
                FailureActions failure = (FailureActions)Marshal.PtrToStructure(buffer, typeof(FailureActions));
                Require(failure.Count <= 64);
                List<Dictionary<string, object>> actions = new List<Dictionary<string, object>>();
                for (int index = 0; index < failure.Count; index++)
                {
                    RecoveryAction action = (RecoveryAction)Marshal.PtrToStructure(IntPtr.Add(failure.Actions, index * Marshal.SizeOf(typeof(RecoveryAction))), typeof(RecoveryAction));
                    actions.Add(new Dictionary<string, object> { { "type", action.Type }, { "delay", action.Delay } });
                }
                result["failure"] = new Dictionary<string, object> { { "reset", failure.ResetPeriod }, { "reboot", Marshal.PtrToStringUni(failure.Reboot) },
                    { "command", Marshal.PtrToStringUni(failure.Command) }, { "actions", actions } };
                QueryServiceObjectSecurity(service, 4, null, 0, out needed); Require(needed > 0 && needed <= 65536);
                byte[] security = new byte[needed]; RequireWin32(QueryServiceObjectSecurity(service, 4, security, security.Length, out needed));
                result["security"] = Convert.ToBase64String(security); return result;
            }
            finally { if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer); if (service != IntPtr.Zero) CloseServiceHandle(service); if (manager != IntPtr.Zero) CloseServiceHandle(manager); }
        }
        private static void UpgradeDisableService()
        {
            IntPtr manager = IntPtr.Zero, service = IntPtr.Zero;
            try
            {
                manager = OpenSCManager(null, null, 1); RequireWin32(manager != IntPtr.Zero);
                service = OpenService(manager, Name, AllAccess);
                if (service == IntPtr.Zero) { Require(Marshal.GetLastWin32Error() == MissingService); return; }
                AdmitConfiguration(service, InstallRoot);
                RequireWin32(ChangeServiceConfig(service, 0xFFFFFFFF, 4, 0xFFFFFFFF, null, null, IntPtr.Zero, null, null, null, null));
                StopAndWait(service);
            }
            finally { if (service != IntPtr.Zero) CloseServiceHandle(service); if (manager != IntPtr.Zero) CloseServiceHandle(manager); }
        }
        private static void UpgradeServiceRestore(Dictionary<string, object> snapshot)
        {
            IntPtr manager = IntPtr.Zero, service = IntPtr.Zero, buffer = IntPtr.Zero, reboot = IntPtr.Zero, command = IntPtr.Zero;
            try
            {
                manager = OpenSCManager(null, null, 3); RequireWin32(manager != IntPtr.Zero);
                service = OpenService(manager, Name, AllAccess);
                if (!(bool)snapshot["present"])
                {
                    if (service != IntPtr.Zero) { AdmitConfiguration(service, InstallRoot); StopAndWait(service); RequireWin32(DeleteService(service)); }
                    else Require(Marshal.GetLastWin32Error() == MissingService);
                    return;
                }
                RequireWin32(service != IntPtr.Zero); AdmitConfiguration(service, InstallRoot); StopAndWait(service);
                Require(String.Equals((string)snapshot["binary"], "\"" + Path.Combine(InstallRoot, "K5VisionRecorder.exe") + "\"", StringComparison.OrdinalIgnoreCase) &&
                    String.Equals((string)snapshot["account"], Account, StringComparison.OrdinalIgnoreCase));
                RequireWin32(ChangeServiceConfig(service, 0x10, Convert.ToUInt32(snapshot["start"]), Convert.ToUInt32(snapshot["error"]),
                    (string)snapshot["binary"], snapshot["group"] as string, IntPtr.Zero,
                    snapshot["dependencies"] as string, (string)snapshot["account"], null, (string)snapshot["display"]));
                foreach (int kind in new[] { 3, 4, 5 })
                { Flag flag = new Flag { Value = Convert.ToUInt32(snapshot["flag" + kind]) }; RequireWin32(ChangeServiceConfig2(service, kind, ref flag)); }
                Dictionary<string, object> failure = (Dictionary<string, object>)snapshot["failure"];
                List<Dictionary<string, object>> actions = UpgradeRows(failure["actions"]); int size = Marshal.SizeOf(typeof(RecoveryAction));
                buffer = Marshal.AllocHGlobal(Math.Max(1, actions.Count) * size);
                for (int index = 0; index < actions.Count; index++) Marshal.StructureToPtr(new RecoveryAction {
                    Type = Convert.ToUInt32(actions[index]["type"]), Delay = Convert.ToUInt32(actions[index]["delay"]) }, IntPtr.Add(buffer, index * size), false);
                reboot = failure["reboot"] == null ? IntPtr.Zero : Marshal.StringToHGlobalUni((string)failure["reboot"]);
                command = failure["command"] == null ? IntPtr.Zero : Marshal.StringToHGlobalUni((string)failure["command"]);
                FailureActions recovery = new FailureActions { ResetPeriod = Convert.ToUInt32(failure["reset"]), Reboot = reboot, Command = command,
                    Count = (uint)actions.Count, Actions = buffer };
                RequireWin32(ChangeServiceConfig2(service, 2, ref recovery)); Marshal.FreeHGlobal(buffer); buffer = IntPtr.Zero;
                IntPtr description = Marshal.StringToHGlobalUni(snapshot["description"] as string ?? "");
                try { buffer = Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(buffer, description); RequireWin32(ChangeServiceConfig2Raw(service, 1, buffer)); }
                finally { if (description != IntPtr.Zero) Marshal.FreeHGlobal(description); }
                byte[] security = Convert.FromBase64String((string)snapshot["security"]); RequireWin32(SetServiceObjectSecurity(service, 4, security));
                if ((bool)snapshot["running"])
                {
                    // A service can be administratively disabled while still
                    // running. Restore that exact combination without granting
                    // a permanent automatic start policy.
                    bool disabled = Convert.ToUInt32(snapshot["start"]) == 4;
                    if (disabled) RequireWin32(ChangeServiceConfig(service, 0xFFFFFFFF, 3, 0xFFFFFFFF, null, null, IntPtr.Zero, null, null, null, null));
                    if (!StartService(service, 0, IntPtr.Zero)) Require(Marshal.GetLastWin32Error() == 1056);
                    UpgradeAwaitReady(service, File.Exists(Path.Combine(DataRoot, "identity", "identity.json")));
                    if (disabled) RequireWin32(ChangeServiceConfig(service, 0xFFFFFFFF, 4, 0xFFFFFFFF, null, null, IntPtr.Zero, null, null, null, null));
                }
                else Require(Status(service).State == 1);
            }
            finally { if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer); if (reboot != IntPtr.Zero) Marshal.FreeHGlobal(reboot);
                if (command != IntPtr.Zero) Marshal.FreeHGlobal(command); if (service != IntPtr.Zero) CloseServiceHandle(service); if (manager != IntPtr.Zero) CloseServiceHandle(manager); }
        }
        private static void UpgradeAwaitReady(IntPtr service, bool initialized)
        {
            Stopwatch elapsed = Stopwatch.StartNew();
            while (elapsed.ElapsedMilliseconds < 45000)
            {
                ProcessStatus status = Status(service); Require(status.State != 1);
                if (status.State == 4)
                {
                    try
                    {
                        string state = (string)RecorderClient.Exchange(RecorderPaths.Request("status"), false)["status"];
                        if (state == "running" || (!initialized && (state == "account_required" || state == "migration_required"))) return;
                    }
                    catch { }
                }
                Thread.Sleep(100);
            }
            throw new InvalidOperationException();
        }

        private static long UpgradeProcessCreated(IntPtr process)
        {
            long created, exited, kernel, user; RequireWin32(GetProcessTimes(process, out created, out exited, out kernel, out user)); Require(created > 0); return created;
        }
        private static void UpgradeCaptureParent(Dictionary<string, object> journal)
        {
            UpgradeBasicProcess information = new UpgradeBasicProcess(); int returned;
            Require(NtQueryInformationProcess(Process.GetCurrentProcess().Handle, 0, ref information,
                Marshal.SizeOf(typeof(UpgradeBasicProcess)), out returned) == 0);
            long parent = information.Parent.ToInt64(); Require(parent > 0 && parent <= UInt32.MaxValue);
            IntPtr process = OpenProcess(0x00101000u, false, (uint)parent); RequireWin32(process != IntPtr.Zero);
            try { Require(WaitForSingleObject(process, 0) == 0x102u); journal["setup_pid"] = parent.ToString(CultureInfo.InvariantCulture);
                journal["setup_created"] = UpgradeProcessCreated(process).ToString(CultureInfo.InvariantCulture); }
            finally { CloseHandle(process); }
        }
        private static bool UpgradeSetupAlive(Dictionary<string, object> journal, bool wait)
        {
            uint pid = UInt32.Parse((string)journal["setup_pid"], CultureInfo.InvariantCulture);
            long created = Int64.Parse((string)journal["setup_created"], CultureInfo.InvariantCulture);
            IntPtr process = OpenProcess(0x00101000u, false, pid);
            if (process == IntPtr.Zero) { Require(Marshal.GetLastWin32Error() == 87); return false; }
            try
            {
                if (UpgradeProcessCreated(process) != created) return false;
                if (!wait) return WaitForSingleObject(process, 0) == 0x102u;
                Require(WaitForSingleObject(process, 540000) == 0); return false;
            }
            finally { CloseHandle(process); }
        }
        private static Dictionary<string, object> UpgradePending()
        {
            Dictionary<string, object> journal = UpgradeRead(UpgradeJournal);
            Require(journal["schema_version"] is int && (int)journal["schema_version"] == 1 &&
                journal["profile_format"] is int && (int)journal["profile_format"] == UpgradeProfileFormat &&
                journal["prior"] is bool && journal["site_snapshot"] is bool && journal["setup_sid"] is string &&
                (string)journal["guard_sha256"] == UpgradeHash(UpgradeGuard));
            Require((string)journal["phase"] == "intent" || (string)journal["phase"] == "stopping" ||
                (string)journal["phase"] == "stopped" ||
                (string)journal["phase"] == "site-saved" || (string)journal["phase"] == "replacing" ||
                (string)journal["phase"] == "restoring" || (string)journal["phase"] == "state-preserved" ||
                (string)journal["phase"] == "restored" || (string)journal["phase"] == "committed");
            if ((bool)journal["prior"]) UpgradeInventoryRows(((Dictionary<string, object>)journal["identity"])["inventory"]);
            if ((bool)journal["site_snapshot"])
            {
                UpgradeInventoryRows(journal["site_inventory"]);
                UpgradeInventoryRows(journal["site_backup_inventory"]);
            }
            return journal;
        }

        private static IntPtr UpgradeAwaitRecoveryActor(Dictionary<string, object> journal)
        {
            // Task.Run acknowledges asynchronous dispatch only. Admit a live,
            // actual SYSTEM actor after its own image/journal startup checks.
            Stopwatch elapsed = Stopwatch.StartNew();
            while (elapsed.ElapsedMilliseconds < 30000)
            {
                if (File.Exists(UpgradeActor))
                {
                    Dictionary<string, object> actor = UpgradeRead(UpgradeActor);
                    Require(actor.Count == 3 && actor["pid"] is string && actor["created"] is string &&
                        actor["guard_sha256"] is string && (string)actor["guard_sha256"] == (string)journal["guard_sha256"]);
                    uint pid = 0; long birth = 0;
                    Require(UInt32.TryParse((string)actor["pid"], NumberStyles.None, CultureInfo.InvariantCulture, out pid) && pid != 0 &&
                        Int64.TryParse((string)actor["created"], NumberStyles.None, CultureInfo.InvariantCulture, out birth) && birth > 0);
                    IntPtr process = OpenProcess(0x00101000u, false, pid);
                    RequireWin32(process != IntPtr.Zero);
                    IntPtr token = IntPtr.Zero, information = IntPtr.Zero;
                    bool retain = false;
                    try
                    {
                        Require(UpgradeProcessCreated(process) == birth && WaitForSingleObject(process, 0) == 0x102u);
                        StringBuilder image = new StringBuilder(4096); uint size = (uint)image.Capacity;
                        RequireWin32(UpgradeQueryProcessImage(process, 0, image, ref size));
                        Require(String.Equals(Custody.OrdinaryAbsolute(image.ToString()),
                            Custody.OrdinaryAbsolute(UpgradeGuard), StringComparison.OrdinalIgnoreCase));
                        RequireWin32(OpenProcessToken(process, 8, out token));
                        int needed;
                        UpgradeGetTokenInformation(token, 1, IntPtr.Zero, 0, out needed);
                        Require(needed >= IntPtr.Size && needed <= 4096);
                        information = Marshal.AllocHGlobal(needed);
                        RequireWin32(UpgradeGetTokenInformation(token, 1, information, needed, out needed));
                        Require(new SecurityIdentifier(Marshal.ReadIntPtr(information)).Value == "S-1-5-18");
                        RequireWin32(UpgradeGetTokenInformation(token, 12, information, sizeof(uint), out needed));
                        Require(Marshal.ReadInt32(information) == 0 &&
                            UpgradeHash(UpgradeGuard) == (string)journal["guard_sha256"] &&
                            UpgradeProcessCreated(process) == birth && WaitForSingleObject(process, 0) == 0x102u);
                        retain = true;
                        return process;
                    }
                    finally
                    {
                        if (information != IntPtr.Zero) Marshal.FreeHGlobal(information);
                        if (token != IntPtr.Zero) CloseHandle(token);
                        if (!retain) CloseHandle(process);
                    }
                }
                Thread.Sleep(50);
            }
            throw new InvalidOperationException();
        }

        private static void UpgradeBegin()
        {
            refusalPhase = RefusalPhase.UpgradeRoot;
            AdmitUpgradeRoot(true);
            refusalPhase = RefusalPhase.UpgradeExistingState;
            Require(!File.Exists(UpgradeJournal) && !Directory.Exists(UpgradePrevious) && !Directory.Exists(UpgradeFailed) && !Directory.Exists(UpgradeSite));
            UpgradeWaitPreviousActor();
            if (Directory.Exists(DataRoot)) UpgradeAdmitStableMigration();
            bool prior = Directory.Exists(InstallRoot) && Directory.GetFileSystemEntries(InstallRoot).Length != 0;
            Dictionary<string, object> identity = prior ? UpgradePriorIdentity(InstallRoot) : null;
            Dictionary<string, object> journal = new Dictionary<string, object> { { "schema_version", 1 }, { "profile_format", UpgradeProfileFormat },
                { "phase", "intent" }, { "prior", prior }, { "identity", identity }, { "service", UpgradeServiceSnapshot() },
                { "uninstall", UpgradeRegistrySnapshot() }, { "site_present", Directory.Exists(DataRoot) }, { "site_snapshot", false },
                { "previous_committed", File.Exists(UpgradeCommitted) ? UpgradeRead(UpgradeCommitted) : null },
                { "setup_sid", WindowsIdentity.GetCurrent().User.Value } };
            if (!prior) Require(!(bool)((Dictionary<string, object>)journal["service"])["present"]);
            refusalPhase = RefusalPhase.UpgradeParent;
            UpgradeCaptureParent(journal);
            refusalPhase = RefusalPhase.UpgradeJournal;
            string self = Process.GetCurrentProcess().MainModule.FileName;
            if (File.Exists(UpgradeGuard)) { Custody.AdmitCode(UpgradeGuard, UpgradeRoot); File.Delete(UpgradeGuard); }
            using (FileStream input = new FileStream(self, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (FileStream output = new FileStream(UpgradeGuard, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 65536, FileOptions.WriteThrough, UpgradeFileSecurity()))
            { input.CopyTo(output); output.Flush(true); }
            journal["guard_sha256"] = UpgradeHash(UpgradeGuard);
            UpgradeWrite(UpgradeJournal, journal);
            // The recovery actor is durable and runnable before the first stop,
            // service-policy change, site snapshot or application replacement.
            IntPtr recoveryActor = IntPtr.Zero;
            try
            {
                refusalPhase = RefusalPhase.UpgradeRecoveryRegister;
                UpgradeRecoveryTask.Register(UpgradeGuard);
                refusalPhase = RefusalPhase.UpgradeRecoveryLaunch;
                UpgradeRecoveryTask.Launch(UpgradeGuard);
                refusalPhase = RefusalPhase.UpgradeRecoveryActor;
                recoveryActor = UpgradeAwaitRecoveryActor(journal);
                // This durable boundary distinguishes an untouched intent from
                // a crash during the first SCM mutation, including stop failure.
                refusalPhase = RefusalPhase.UpgradeStop;
                journal["phase"] = "stopping"; UpgradeWrite(UpgradeJournal, journal);
                Require(WaitForSingleObject(recoveryActor, 0) == 0x102u);
                UpgradeDisableService();
                Require(WaitForSingleObject(recoveryActor, 0) == 0x102u);
                journal["phase"] = "stopped"; UpgradeWrite(UpgradeJournal, journal);
            }
            catch (Exception error)
            {
                // Capture the original finite stage/detail before cleanup can
                // change the active phase or replace it with its own failure.
                Refused refusal = error as Refused ?? new Refused(error);
                if ((string)journal["phase"] == "intent")
                {
                    // No service, site or application mutation was attempted.
                    // A late actor sees a durable completed state or no journal.
                    refusalPhase = RefusalPhase.UpgradeAbortCleanup;
                    journal["phase"] = "restored"; UpgradeWrite(UpgradeJournal, journal);
                    UpgradeCleanup(journal);
                }
                throw refusal;
            }
            finally { if (recoveryActor != IntPtr.Zero) CloseHandle(recoveryActor); }
            refusalPhase = RefusalPhase.UpgradeSiteSnapshot;
            if ((bool)journal["site_present"])
            {
                List<Dictionary<string, object>> rows = UpgradeInventory(DataRoot, true);
                journal["site_inventory"] = rows;
                Directory.CreateDirectory(UpgradeSite, UpgradeDirectorySecurity());
                foreach (Dictionary<string, object> row in rows)
                {
                    string relative = (string)row["path"], target = Path.Combine(UpgradeSite, relative.Replace('/', '\\'));
                    if ((bool)row["directory"]) { if (relative != "") Directory.CreateDirectory(target, UpgradeDirectorySecurity()); continue; }
                    string source = Path.Combine(DataRoot, relative.Replace('/', '\\'));
                    using (UpgradeReadEntry entry = new UpgradeReadEntry(source, relative))
                    using (FileStream output = new FileStream(target, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 65536, FileOptions.WriteThrough, UpgradeFileSecurity()))
                    { Require(UpgradeHash(entry.Content) == (string)row["sha256"]); entry.Content.Position = 0; entry.Content.CopyTo(output); output.Flush(true); }
                }
                journal["site_backup_inventory"] = UpgradeInventory(UpgradeSite, false);
                journal["site_snapshot"] = true;
            }
            journal["phase"] = "site-saved"; UpgradeWrite(UpgradeJournal, journal);
            // Durable intent precedes the rename. A recovery after a crash on
            // either side can distinguish the actual ordinary directory ID.
            refusalPhase = RefusalPhase.UpgradeReplacement;
            journal["phase"] = "replacing"; UpgradeWrite(UpgradeJournal, journal);
            if (prior) { Directory.Move(InstallRoot, UpgradePrevious); UpgradeVerify(UpgradePrevious, identity["inventory"], false, true); }
            else if (Directory.Exists(InstallRoot)) { Custody.AdmitCode(InstallRoot, InstallRoot); Directory.Delete(InstallRoot, false); }
            refusalPhase = RefusalPhase.UpgradeInstallRoot;
            PrepareCode(InstallRoot);
        }

        private static void UpgradeDeleteTree(string root, bool site)
        {
            List<Dictionary<string, object>> rows = UpgradeInventory(root, site);
            rows.Sort((left, right) => ((string)right["path"]).Length.CompareTo(((string)left["path"]).Length));
            foreach (Dictionary<string, object> row in rows)
            {
                string path = (string)row["path"]; if (path == "" && site) continue;
                string full = Path.Combine(root, path.Replace('/', '\\'));
                if ((bool)row["directory"]) { if (!site || Directory.GetFileSystemEntries(full).Length == 0) Directory.Delete(full, false); }
                else File.Delete(full);
            }
        }
        private static void UpgradeSecureDiscardTree(string root, string setupSid)
        {
            List<Dictionary<string, object>> rows = UpgradeInventory(root, false, setupSid);
            HashSet<string> files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Dictionary<string, object> row in rows)
                ((bool)row["directory"] ? directories : files).Add((string)row["path"]);
            Dictionary<string, PinnedEntry> pinned = new Dictionary<string, PinnedEntry>(StringComparer.OrdinalIgnoreCase);
            try
            {
                PinCodeTree(root, root, files, directories, pinned);
                HashSet<string> observed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                RecheckCodeInventory(root, root, pinned, observed); Require(observed.Count == pinned.Count);
                // All handles deny writers and namespace replacement before
                // any formerly Setup-owned object loses that write authority.
                foreach (PinnedEntry entry in pinned.Values) entry.ApplySecurity();
                foreach (PinnedEntry entry in pinned.Values) entry.AssertOrdinary();
            }
            finally { foreach (PinnedEntry entry in pinned.Values) entry.Dispose(); }
            UpgradeInventory(root, false);
        }
        private static void UpgradeRestore(Dictionary<string, object> journal)
        {
            string phase = (string)journal["phase"];
            if (phase == "committed" || phase == "restored") { UpgradeCleanup(journal); return; }
            if (phase == "intent")
            {
                // Begin persists stopping BEFORE its first service change.
                // Even after a crash, an intent can only discard owned setup
                // preparation; it must not stop the untouched old recorder.
                Require(!(bool)journal["site_snapshot"] && !Directory.Exists(UpgradePrevious) &&
                    !Directory.Exists(UpgradeFailed) && !Directory.Exists(UpgradeSite));
                journal["phase"] = "restored"; UpgradeWrite(UpgradeJournal, journal);
                UpgradeCleanup(journal); return;
            }
            bool prior = (bool)journal["prior"];
            Dictionary<string, object> identity = prior ? (Dictionary<string, object>)journal["identity"] : null;
            bool previous = Directory.Exists(UpgradePrevious);
            if (prior && previous) UpgradeVerify(UpgradePrevious, identity["inventory"], false, true);
            if (prior && !previous) UpgradeVerify(InstallRoot, identity["inventory"], false, true);
            UpgradeDisableService();
            bool siteRestored = phase == "state-preserved";
            if (!siteRestored) { journal["phase"] = "restoring"; UpgradeWrite(UpgradeJournal, journal); }
            if (previous)
            {
                if (Directory.Exists(InstallRoot)) { Require(!Directory.Exists(UpgradeFailed));
                    UpgradeSecureDiscardTree(InstallRoot, (string)journal["setup_sid"]); Directory.Move(InstallRoot, UpgradeFailed); }
                Directory.Move(UpgradePrevious, InstallRoot);
            }
            else if (!prior && Directory.Exists(InstallRoot))
            { UpgradeSecureDiscardTree(InstallRoot, (string)journal["setup_sid"]); UpgradeDeleteTree(InstallRoot, false); }
            if (!siteRestored)
            {
                // Compatible format1 metadata is deliberately preserved, never rewound.
                // The protected snapshot remains available until the old engine
                // has independently admitted and started with this live state.
                UpgradeRegistryRestore((Dictionary<string, object>)journal["uninstall"]);
                if (journal["previous_committed"] == null) { if (File.Exists(UpgradeCommitted)) File.Delete(UpgradeCommitted); }
                else UpgradeWrite(UpgradeCommitted, (Dictionary<string, object>)journal["previous_committed"]);
                // Once compatible live state has been preserved, retries may restart
                // the old recorder but must not rewind newly accepted work.
                journal["phase"] = "state-preserved"; UpgradeWrite(UpgradeJournal, journal);
            }
            UpgradeServiceRestore((Dictionary<string, object>)journal["service"]);
            if (prior) UpgradeVerify(InstallRoot, identity["inventory"], false, true);
            journal["phase"] = "restored"; UpgradeWrite(UpgradeJournal, journal);
            UpgradeCleanup(journal);
        }
        private static void UpgradeCleanup(Dictionary<string, object> journal)
        {
            Require((string)journal["phase"] == "committed" || (string)journal["phase"] == "restored");
            if ((string)journal["phase"] == "committed") UpgradeCompleteActivation();
            if (Directory.Exists(UpgradePrevious))
            {
                UpgradeVerifyCleanupRemainder(UpgradePrevious, ((Dictionary<string, object>)journal["identity"])["inventory"]);
                UpgradeDeleteTree(UpgradePrevious, false);
            }
            if (Directory.Exists(UpgradeFailed)) UpgradeDeleteTree(UpgradeFailed, false);
            // Snapshot files are admin-only copies with deliberately different
            // ACLs from live site state; admit as code, never as service data.
            if (Directory.Exists(UpgradeSite))
            {
                if ((bool)journal["site_snapshot"]) UpgradeVerifyCleanupRemainder(UpgradeSite, journal["site_backup_inventory"]);
                UpgradeDeleteTree(UpgradeSite, false);
            }
            UpgradeRecoveryTask.Remove(UpgradeGuard);
            File.Delete(UpgradeJournal);
        }
        private static void UpgradeCommit()
        {
            AdmitUpgradeRoot(false); Dictionary<string, object> journal = UpgradePending();
            Require((string)journal["phase"] == "replacing" && UpgradeSetupAlive(journal, false));
            Custody.VerifyPayload(InstallRoot);
            IntPtr manager = IntPtr.Zero, service = IntPtr.Zero;
            try
            {
                manager = OpenSCManager(null, null, 1); RequireWin32(manager != IntPtr.Zero);
                service = OpenService(manager, Name, QueryConfig | QueryStatus); RequireWin32(service != IntPtr.Zero); AdmitConfiguration(service, InstallRoot);
                UpgradeAwaitReady(service, File.Exists(Path.Combine(DataRoot, "identity", "identity.json")));
            }
            finally { if (service != IntPtr.Zero) CloseServiceHandle(service); if (manager != IntPtr.Zero) CloseServiceHandle(manager); }
            UpgradeWrite(UpgradeCommitted, new Dictionary<string, object> { { "profile_format", UpgradeProfileFormat }, { "head_sha", PayloadIdentity.HeadSha },
                { "manifest_sha256", PayloadIdentity.ManifestSha256 }, { "launcher_sha256", UpgradeHash(Path.Combine(InstallRoot, "K5Vision.exe")) } });
            journal["phase"] = "committed"; UpgradeWrite(UpgradeJournal, journal);
            UpgradeCompleteActivation(true);
            // Keep the protected guard available until the waiting actor exits.
            // It observes this durable committed phase and performs cleanup
            // after Setup has released its lease and finished its own writes.
        }
        private static bool UpgradeActivationPending()
        {
            if (!Directory.Exists(UpgradeRoot) || !File.Exists(UpgradeJournal)) return false;
            AdmitUpgradeRoot(false);
            string phase = (string)UpgradePending()["phase"];
            return phase != "committed" && phase != "restored";
        }
        private static void UpgradeCompleteActivation(bool payloadVerifiedInThisInvocation = false)
        {
            // Commit already performs this full check in this same trusted,
            // operation-leased invocation. The independent recovery actor must
            // perform it again before enabling boot or deleting any snapshot.
            if (!payloadVerifiedInThisInvocation) Custody.VerifyPayload(InstallRoot);
            Dictionary<string, object> committed = UpgradeRead(UpgradeCommitted);
            Require((string)committed["head_sha"] == PayloadIdentity.HeadSha &&
                (string)committed["manifest_sha256"] == PayloadIdentity.ManifestSha256 &&
                (string)committed["launcher_sha256"] == UpgradeHash(Path.Combine(InstallRoot, "K5Vision.exe")));
            IntPtr manager = IntPtr.Zero, service = IntPtr.Zero;
            try
            {
                manager = OpenSCManager(null, null, 1); RequireWin32(manager != IntPtr.Zero);
                service = OpenService(manager, Name, AllAccess); RequireWin32(service != IntPtr.Zero); AdmitConfiguration(service, InstallRoot);
                // The durable committed phase is already present. Recovery can
                // finish this step after a crash without ever rolling back a
                // verified, committed version.
                RequireWin32(ChangeServiceConfig(service, 0xFFFFFFFF, 2, 0xFFFFFFFF, null, null, IntPtr.Zero, null, null, null, null));
                if (Status(service).State == 1)
                    if (!StartService(service, 0, IntPtr.Zero)) Require(Marshal.GetLastWin32Error() == 1056);
                UpgradeAwaitReady(service, File.Exists(Path.Combine(DataRoot, "identity", "identity.json")));
            }
            finally { if (service != IntPtr.Zero) CloseServiceHandle(service); if (manager != IntPtr.Zero) CloseServiceHandle(manager); }
        }
        private static int UpgradeExecute(string operation, string root)
        {
            refusalPhase = RefusalPhase.Preflight;
            Require(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
            Require(String.Equals(Custody.OrdinaryAbsolute(root), Custody.OrdinaryAbsolute(InstallRoot), StringComparison.OrdinalIgnoreCase));
            if (operation == "upgrade-repair")
            {
                if (!Directory.Exists(UpgradeRoot)) return 0;
                AdmitUpgradeRoot(false);
                if (!File.Exists(UpgradeJournal)) return 0;
                UpgradePending();
                // Recovery belongs to the durable actor. Do not race it while
                // this new Setup holds the machine lease or try to replace its
                // still-mapped guard image. It will proceed when Setup exits.
                UpgradeRecoveryTask.Register(UpgradeGuard); UpgradeRecoveryTask.Launch(UpgradeGuard);
                return 1;
            }
            if (operation == "upgrade-begin") { UpgradeBegin(); return 0; }
            if (operation == "upgrade-commit") { UpgradeCommit(); return 0; }
            throw new InvalidOperationException();
        }
        internal static int RecoverUpgradeActor()
        {
            bool owned = false; Mutex mutex = null;
            try
            {
                Require(WindowsIdentity.GetCurrent().User.Value == "S-1-5-18");
                AdmitUpgradeRoot(false); if (!File.Exists(UpgradeJournal)) return 0;
                Dictionary<string, object> journal = UpgradePending();
                string self = Custody.OrdinaryAbsolute(Process.GetCurrentProcess().MainModule.FileName);
                Require(String.Equals(self, Custody.OrdinaryAbsolute(UpgradeGuard), StringComparison.OrdinalIgnoreCase) &&
                    UpgradeHash(self) == (string)journal["guard_sha256"]);
                UpgradeWrite(UpgradeActor, new Dictionary<string, object> {
                    { "pid", Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture) },
                    { "created", UpgradeProcessCreated(Process.GetCurrentProcess().Handle).ToString(CultureInfo.InvariantCulture) },
                    { "guard_sha256", (string)journal["guard_sha256"] } });
                UpgradeSetupAlive(journal, true);
                MutexSecurity security = new MutexSecurity(); security.SetSecurityDescriptorSddlForm("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
                bool created; mutex = new Mutex(false, InstallationMutex, out created, security);
                try { owned = mutex.WaitOne(120000); } catch (AbandonedMutexException) { owned = true; }
                Require(owned);
                using (UpgradeOperationLease operationLease = new UpgradeOperationLease())
                {
                    if (!File.Exists(UpgradeJournal)) return 0;
                    journal = UpgradePending(); Require(!UpgradeSetupAlive(journal, false)); UpgradeRestore(journal); return 0;
                }
            }
            catch { return 1; }
            finally { if (owned) mutex.ReleaseMutex(); if (mutex != null) mutex.Dispose(); }
        }
        private static void UpgradeWaitPreviousActor()
        {
            if (!File.Exists(UpgradeActor)) return;
            Dictionary<string, object> actor = UpgradeRead(UpgradeActor);
            Require(actor.Count == 3 && (string)actor["guard_sha256"] == UpgradeHash(UpgradeGuard));
            uint pid = UInt32.Parse((string)actor["pid"], CultureInfo.InvariantCulture);
            long created = Int64.Parse((string)actor["created"], CultureInfo.InvariantCulture);
            IntPtr process = OpenProcess(0x00101000u, false, pid);
            if (process == IntPtr.Zero) Require(Marshal.GetLastWin32Error() == 87);
            else
            {
                try { if (UpgradeProcessCreated(process) == created) Require(WaitForSingleObject(process, 5000) == 0); }
                finally { CloseHandle(process); }
            }
            File.Delete(UpgradeActor);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UpgradePrivilegeValue { internal uint Low; internal int High; }
        [StructLayout(LayoutKind.Sequential)]
        private struct UpgradeTokenPrivilege { internal uint Count; internal UpgradePrivilegeValue Value; internal uint Attributes; }
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValue(string system, string name, out UpgradePrivilegeValue value);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref UpgradeTokenPrivilege value,
            int length, out UpgradeTokenPrivilege previous, out int returned);
        private sealed class UpgradeRegistryPrivilege : IDisposable
        {
            private IntPtr token;
            private UpgradeTokenPrivilege previous;
            internal UpgradeRegistryPrivilege()
            {
                Require(WindowsIdentity.GetCurrent().User.Value == "S-1-5-18");
                RequireWin32(OpenProcessToken(Process.GetCurrentProcess().Handle, 0x28, out token));
                try
                {
                    UpgradePrivilegeValue value; RequireWin32(LookupPrivilegeValue(null, "SeRestorePrivilege", out value));
                    UpgradeTokenPrivilege enable = new UpgradeTokenPrivilege { Count = 1, Value = value, Attributes = 2 }; int returned;
                    RequireWin32(AdjustTokenPrivileges(token, false, ref enable, Marshal.SizeOf(typeof(UpgradeTokenPrivilege)), out previous, out returned));
                    Require(Marshal.GetLastWin32Error() == 0);
                }
                catch { CloseHandle(token); token = IntPtr.Zero; throw; }
            }
            public void Dispose()
            {
                if (token == IntPtr.Zero) return;
                UpgradeTokenPrivilege ignored; int returned;
                AdjustTokenPrivileges(token, false, ref previous, Marshal.SizeOf(typeof(UpgradeTokenPrivilege)), out ignored, out returned);
                CloseHandle(token); token = IntPtr.Zero;
            }
        }

    }
}
