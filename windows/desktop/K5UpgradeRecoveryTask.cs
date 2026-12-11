using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace K5VisionDesktop
{
    // Only the admitted native upgrade transaction calls this wrapper. No shell,
    // supplied task name, arbitrary action or alternate security principal exists.
    internal static class UpgradeRecoveryTask
    {
        private const string TaskName = "K5 Vision Upgrade Recovery";
        private const string Arguments = "--installation-upgrade-recover";
        private const string SystemSid = "S-1-5-18";
        private const string AdministratorsSid = "S-1-5-32-544";
        private const string TaskSecurity = "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";
        private const int MissingTask = unchecked((int)0x80070002);

        private sealed class Connection : IDisposable
        {
            private readonly List<object> objects = new List<object>();
            internal object Service;
            internal object Folder;

            internal Connection()
            {
                try
                {
                    Service = Keep(Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true)));
                    dynamic service = Service;
                    service.Connect();
                    Folder = Keep(service.GetFolder("\\"));
                }
                catch { Dispose(); throw; }
            }

            internal dynamic Keep(object value)
            {
                if (value != null && Marshal.IsComObject(value))
                {
                    bool found = false;
                    foreach (object previous in objects)
                        if (Object.ReferenceEquals(previous, value)) found = true;
                    if (!found) objects.Add(value);
                }
                return value;
            }

            internal object ReadTask()
            {
                try { return Keep(((dynamic)Folder).GetTask(TaskName)); }
                catch (COMException error)
                {
                    if (error.ErrorCode == MissingTask) return null;
                    throw;
                }
                catch (FileNotFoundException error)
                {
                    // .NET Framework maps this COM HRESULT to a managed type.
                    // A named managed file/dependency failure is not task absence.
                    if (error.HResult == MissingTask && String.IsNullOrEmpty(error.FileName)) return null;
                    throw;
                }
            }

            public void Dispose()
            {
                for (int index = objects.Count - 1; index >= 0; index--)
                    Marshal.FinalReleaseComObject(objects[index]);
                objects.Clear();
                Service = null;
                Folder = null;
            }
        }

        private static void Require(bool value)
        {
            if (!value) throw new InvalidOperationException("Upgrade recovery task admission failed.");
        }

        private static string AdmitGuard(string guardPath)
        {
            Require(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator));
            string root = Custody.OrdinaryAbsolute(Path.Combine(
                Path.GetDirectoryName(ServiceInstallation.InstallRoot), "K5 Vision Upgrade State"));
            string expected = Path.Combine(root, "K5VisionUpgradeGuard.exe");
            string admitted = Custody.OrdinaryAbsolute(guardPath);
            Require(String.Equals(admitted, expected, StringComparison.OrdinalIgnoreCase));
            Custody.AdmitCode(root, root);
            Custody.AdmitCode(admitted, root);
            FileAttributes attributes = File.GetAttributes(admitted);
            Require((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0);
            DirectorySecurity security = Directory.GetAccessControl(root,
                AccessControlSections.Owner | AccessControlSections.Access);
            string owner = security.GetOwner(typeof(SecurityIdentifier)).Value;
            Require((owner == SystemSid || owner == AdministratorsSid) && security.AreAccessRulesProtected);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow)
                    Require(rule.IdentityReference.Value == SystemSid || rule.IdentityReference.Value == AdministratorsSid);
            return admitted;
        }

        private static string PrincipalSid(string value)
        {
            try { return new SecurityIdentifier(value).Value; }
            catch (ArgumentException)
            {
                return ((SecurityIdentifier)new NTAccount(value).Translate(typeof(SecurityIdentifier))).Value;
            }
        }

        private static void AdmitTaskSecurity(dynamic task)
        {
            string text = task.GetSecurityDescriptor(7); // OWNER | GROUP | DACL
            RawSecurityDescriptor security = new RawSecurityDescriptor(text);
            Require(security.Owner != null &&
                (security.Owner.Value == SystemSid || security.Owner.Value == AdministratorsSid));
            Require((security.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0 &&
                security.DiscretionaryAcl != null);
            bool system = false, administrators = false;
            foreach (GenericAce entry in security.DiscretionaryAcl)
            {
                CommonAce ace = entry as CommonAce;
                Require(ace != null && !ace.IsCallback);
                if (ace.AceQualifier != AceQualifier.AccessAllowed) continue;
                string sid = ace.SecurityIdentifier.Value;
                Require(sid == SystemSid || sid == AdministratorsSid);
                bool full = ((uint)ace.AccessMask & 0x10000000u) != 0 ||
                    ((uint)ace.AccessMask & 0x001F01FFu) == 0x001F01FFu;
                if (sid == SystemSid && full) system = true;
                if (sid == AdministratorsSid && full) administrators = true;
            }
            Require(system && administrators);
        }

        private static void AdmitTask(Connection connection, object taskObject, string guardPath)
        {
            dynamic task = taskObject;
            Require(String.Equals((string)task.Path, "\\" + TaskName, StringComparison.Ordinal));
            dynamic definition = connection.Keep(task.Definition);
            dynamic principal = connection.Keep(definition.Principal);
            Require(PrincipalSid((string)principal.UserId) == SystemSid &&
                Convert.ToInt32(principal.LogonType) == 5 && Convert.ToInt32(principal.RunLevel) == 1 &&
                String.IsNullOrEmpty((string)principal.GroupId));
            dynamic actions = connection.Keep(definition.Actions);
            Require(Convert.ToInt32(actions.Count) == 1);
            dynamic action = connection.Keep(actions[1]);
            Require(Convert.ToInt32(action.Type) == 0 &&
                String.Equals((string)action.Path, guardPath, StringComparison.OrdinalIgnoreCase) &&
                String.Equals((string)action.Arguments, Arguments, StringComparison.Ordinal) &&
                String.Equals((string)action.WorkingDirectory, Path.GetDirectoryName(guardPath), StringComparison.OrdinalIgnoreCase));
            dynamic triggers = connection.Keep(definition.Triggers);
            Require(Convert.ToInt32(triggers.Count) == 2);
            dynamic trigger = connection.Keep(triggers[1]);
            Require(Convert.ToInt32(trigger.Type) == 8 && (bool)trigger.Enabled &&
                (string)trigger.Id == "K5UpgradeBootRecovery");
            dynamic periodic = connection.Keep(triggers[2]);
            DateTimeOffset start = default(DateTimeOffset);
            Require(Convert.ToInt32(periodic.Type) == 1 && (bool)periodic.Enabled &&
                (string)periodic.Id == "K5UpgradePeriodicRecovery" &&
                String.IsNullOrEmpty((string)periodic.EndBoundary) &&
                DateTimeOffset.TryParseExact((string)periodic.StartBoundary,
                    new[] { "yyyy-MM-ddTHH:mm:ss'Z'", "yyyy-MM-ddTHH:mm:sszzz" }, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out start) && start.Offset == TimeSpan.Zero);
            dynamic repetition = connection.Keep(periodic.Repetition);
            Require((string)repetition.Interval == "PT1M" &&
                String.IsNullOrEmpty((string)repetition.Duration) && !(bool)repetition.StopAtDurationEnd);
            dynamic settings = connection.Keep(definition.Settings);
            Require((bool)settings.Enabled && (bool)settings.Hidden && (bool)settings.StartWhenAvailable &&
                (bool)settings.AllowDemandStart && !(bool)settings.DisallowStartIfOnBatteries &&
                !(bool)settings.StopIfGoingOnBatteries && (string)settings.ExecutionTimeLimit == "PT10M" &&
                (string)settings.RestartInterval == "PT1M" && Convert.ToInt32(settings.RestartCount) == 3 &&
                Convert.ToInt32(settings.MultipleInstances) == 2);
            AdmitTaskSecurity(task);
        }

        internal static void Register(string guardPath)
        {
            guardPath = AdmitGuard(guardPath);
            using (Connection connection = new Connection())
            {
                object existing = connection.ReadTask();
                if (existing != null) { AdmitTask(connection, existing, guardPath); return; }
                dynamic definition = connection.Keep(((dynamic)connection.Service).NewTask(0));
                dynamic registration = connection.Keep(definition.RegistrationInfo);
                registration.Author = "K5 Vision";
                registration.Description = "Restore the previously admitted K5 application after an interrupted upgrade.";
                dynamic principal = connection.Keep(definition.Principal);
                principal.UserId = SystemSid;
                principal.LogonType = 5;
                principal.RunLevel = 1;
                dynamic triggers = connection.Keep(definition.Triggers);
                dynamic trigger = connection.Keep(triggers.Create(8)); // TASK_TRIGGER_BOOT
                trigger.Id = "K5UpgradeBootRecovery";
                trigger.Enabled = true;
                // A repeating trigger survives an installer that outlives all
                // finite failure retries. Reuse validates the recorded boundary
                // without comparing it to a subsequently corrected system clock.
                dynamic periodic = connection.Keep(triggers.Create(1)); // TASK_TRIGGER_TIME
                periodic.Id = "K5UpgradePeriodicRecovery";
                periodic.StartBoundary = DateTime.UtcNow.AddMinutes(1).ToString("yyyy-MM-ddTHH:mm:ss'Z'", CultureInfo.InvariantCulture);
                periodic.Enabled = true;
                dynamic repetition = connection.Keep(periodic.Repetition);
                repetition.Interval = "PT1M";
                repetition.StopAtDurationEnd = false;
                // Duration and EndBoundary stay unset: retry until the admitted
                // transaction commits/restores and removes this owned task.
                dynamic actions = connection.Keep(definition.Actions);
                dynamic action = connection.Keep(actions.Create(0)); // TASK_ACTION_EXEC
                action.Path = guardPath;
                action.Arguments = Arguments;
                action.WorkingDirectory = Path.GetDirectoryName(guardPath);
                dynamic settings = connection.Keep(definition.Settings);
                settings.Enabled = true;
                settings.Hidden = true;
                settings.StartWhenAvailable = true;
                settings.AllowDemandStart = true;
                settings.DisallowStartIfOnBatteries = false;
                settings.StopIfGoingOnBatteries = false;
                settings.ExecutionTimeLimit = "PT10M";
                settings.RestartInterval = "PT1M";
                settings.RestartCount = 3;
                settings.MultipleInstances = 2; // TASK_INSTANCES_IGNORE_NEW
                object task = connection.Keep(((dynamic)connection.Folder).RegisterTaskDefinition(
                    TaskName, definition, 2 | 16, SystemSid, null, 5, TaskSecurity)); // CREATE | DONT_ADD_PRINCIPAL_ACE
                AdmitTask(connection, task, guardPath);
            }
        }

        internal static void Launch(string guardPath)
        {
            guardPath = AdmitGuard(guardPath);
            using (Connection connection = new Connection())
            {
                object task = connection.ReadTask();
                Require(task != null);
                AdmitTask(connection, task, guardPath);
                connection.Keep(((dynamic)task).Run(null));
            }
        }

        internal static void Remove(string guardPath)
        {
            guardPath = AdmitGuard(guardPath);
            using (Connection connection = new Connection())
            {
                object task = connection.ReadTask();
                if (task == null) return;
                AdmitTask(connection, task, guardPath);
                try { ((dynamic)connection.Folder).DeleteTask(TaskName, 0); }
                catch (COMException error) { if (error.ErrorCode != MissingTask) throw; }
                catch (FileNotFoundException error)
                {
                    if (error.HResult != MissingTask || !String.IsNullOrEmpty(error.FileName)) throw;
                }
            }
        }
    }
}
