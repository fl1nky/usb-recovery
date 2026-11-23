using System;
using System.Security.Principal;

namespace UsbRecovery
{
    // The release manifest requests asInvoker: the application never raises UAC
    // on its own. Methods that genuinely cannot work without elevation must
    // therefore be reported as skipped, instead of failing deep inside a worker
    // process with a generic I/O error that looks like a product defect.
    public static class Elevation
    {
        static readonly string[] AdministratorMethods = { "photorec" };

        // Test seam. CI runners are usually elevated, so the gate cannot be
        // exercised from the real process token. Production code never sets it.
        static Func<bool> probe;

        internal static Func<bool> Probe
        {
            get { return probe; }
            set { probe = value; }
        }

        public static bool IsElevated
        {
            get
            {
                if (probe != null) return probe();
                try
                {
                    using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                        return identity != null &&
                            new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                }
                catch (Exception) { return false; }
            }
        }

        public static bool RequiredFor(string methodKey)
        {
            if (String.IsNullOrEmpty(methodKey)) return false;
            foreach (string known in AdministratorMethods)
                if (String.Equals(known, methodKey, StringComparison.Ordinal)) return true;
            return false;
        }

        public static string Explain(string methodKey)
        {
            if (String.Equals(methodKey, "photorec", StringComparison.Ordinal))
                return "PhotoRec требует прав администратора. Открой программу от имени администратора и продолжи сохранённый поиск.";
            return "Для этого метода нужны права администратора.";
        }

        // Physical-drive capture opens \\.\PhysicalDriveN, which Windows denies
        // to a non-elevated process.
        public static bool CanReadPhysicalDisks { get { return IsElevated; } }
    }
}
