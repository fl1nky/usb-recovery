using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using UsbRecovery;

// Guards the internal signatures that the compiled test harnesses reach by
// reflection. Before this contract existed, appending one optional parameter to
// FilesystemRecovery.Recover broke CI inside Enumerable.Single with no hint
// about which method changed. Every expectation below is matched by parameter
// type, so a change fails here with the expected and the actual signature.
public static class RecoverySignatureContractTests
{
    static int checks;
    static readonly List<string> failures = new List<string>();

    static void Check(string name, Action verify)
    {
        checks++;
        try { verify(); }
        catch (Exception error) { failures.Add(name + ": " + error.Message); }
    }

    static Type ContextType()
    {
        Type type = typeof(FilesystemRecovery).Assembly.GetType("UsbRecovery.RecoveryCheckpointContext", false);
        if (type == null) throw new InvalidOperationException("UsbRecovery.RecoveryCheckpointContext is missing.");
        return type;
    }

    static void Signatures()
    {
        Type context = ContextType();
        Check("FilesystemRecovery.Recover checkpoint overload", () =>
            TestReflection.Method(typeof(FilesystemRecovery), "Recover",
                typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<string>),
                typeof(IList<BootCandidate>), typeof(bool), typeof(bool), context, typeof(bool)));
        Check("FilesystemRecovery.Recover public discovery overload", () =>
            TestReflection.Method(typeof(FilesystemRecovery), "Recover",
                typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<string>),
                typeof(IList<BootCandidate>), typeof(bool), typeof(bool)));
        Check("FilesystemRecovery.Recover public simple overload", () =>
            TestReflection.Method(typeof(FilesystemRecovery), "Recover",
                typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<string>)));
        Check("ArchiveSalvage.Recover checkpoint overload", () =>
            TestReflection.Method(typeof(ArchiveSalvage), "Recover",
                typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<long, long>), context));
        Check("FragmentedZipRecovery.Recover checkpoint overload", () =>
            TestReflection.Method(typeof(FragmentedZipRecovery), "Recover",
                typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<long, long>), context));
        Check("MetadataRescue.Recover checkpoint overload", () =>
            TestReflection.Method(typeof(MetadataRescue), "Recover",
                typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<string>),
                typeof(IList<BootCandidate>), typeof(bool), context));
    }

    static void PrivateTreeTraversal()
    {
        // RefsRecovery.TraverseBTree carries a private context type, so only the
        // publicly nameable parameter positions can be asserted here. The ReFS
        // suite still builds the full signature from live objects.
        MethodInfo[] named = typeof(RefsRecovery)
            .GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)
            .Where(m => m.Name == "TraverseBTree").ToArray();
        Check("RefsRecovery.TraverseBTree has exactly two overloads", () =>
        {
            if (named.Length != 2) throw new InvalidOperationException("found " + named.Length + " overloads");
        });
        Check("RefsRecovery.TraverseBTree physical overload shape", () =>
        {
            ParameterInfo[] parameters = named.Single(m => m.GetParameters().Length == 7).GetParameters();
            if (parameters[3].ParameterType != typeof(HashSet<ulong>)) throw new InvalidOperationException("parameter 4 is " + parameters[3].ParameterType.Name);
            if (parameters[4].ParameterType != typeof(int)) throw new InvalidOperationException("parameter 5 is " + parameters[4].ParameterType.Name);
            if (parameters[6].ParameterType != typeof(bool)) throw new InvalidOperationException("parameter 7 is " + parameters[6].ParameterType.Name);
            if (parameters[2].ParameterType.Name != "BlockReference") throw new InvalidOperationException("parameter 3 is " + parameters[2].ParameterType.Name);
        });
    }

    static void CheckpointFields()
    {
        Type context = ContextType();
        Check("RecoveryCheckpointContext.Directory", () =>
            RequireField(context, "Directory", typeof(string)));
        Check("RecoveryCheckpointContext.Method", () =>
            RequireField(context, "Method", typeof(string)));
        Check("RecoveryCheckpointContext.SourceSha256", () =>
            RequireField(context, "SourceSha256", typeof(string)));
        Check("RecoveryCheckpointContext.Settings", () =>
            RequireField(context, "Settings", typeof(string)));
        Check("RecoveryCheckpointContext.Resume", () =>
            RequireField(context, "Resume", typeof(RecoveryMethodCheckpoint)));
        Check("RecoveryCheckpointContext.Commit", () =>
            RequireField(context, "Commit", typeof(Action<RecoveryMethodCheckpoint>)));
    }

    static void RequireField(Type owner, string name, Type expected)
    {
        FieldInfo field = TestReflection.Field(owner, name);
        if (field.FieldType != expected)
            throw new InvalidOperationException(name + " is " + field.FieldType.Name + ", expected " + expected.Name);
    }

    static void OptionsFields()
    {
        foreach (string name in new[] { "IncludeLiveFatFiles", "UnknownNtfsAllocation" })
        {
            string captured = name;
            Check("RecoveryOptions." + captured, () => RequireField(typeof(RecoveryOptions), captured, typeof(bool)));
        }
    }

    static void HelperReportsChanges()
    {
        // The helper itself must fail loudly instead of returning a wrong overload.
        Check("typed lookup rejects an unknown signature", () =>
        {
            try
            {
                // The real checkpoint overload takes Action<long,long>; the
                // wrong delegate type must not silently resolve to it.
                TestReflection.Method(typeof(ArchiveSalvage), "Recover",
                    typeof(string), typeof(string), typeof(CancellationToken), typeof(Action<int>), ContextType());
                throw new InvalidOperationException("typed lookup accepted a signature that does not exist");
            }
            catch (MissingMethodException error)
            {
                if (error.Message.IndexOf("signature changed", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("diagnostic text is missing: " + error.Message);
            }
        });
        Check("typed lookup rejects an unknown field", () =>
        {
            try { TestReflection.Field(typeof(RecoveryOptions), "NoSuchOption"); throw new InvalidOperationException("typed lookup accepted a missing field"); }
            catch (MissingFieldException) { }
        });
    }

    public static int Main(string[] args)
    {
        Signatures();
        PrivateTreeTraversal();
        CheckpointFields();
        OptionsFields();
        HelperReportsChanges();
        if (failures.Count != 0)
        {
            foreach (string failure in failures) Console.WriteLine("FAIL " + failure);
            Console.WriteLine("FAIL RecoverySignatureContract: " + failures.Count + " of " + checks + " contract checks failed");
            return 1;
        }
        Console.WriteLine("PASS RecoverySignatureContract: " + checks + " typed signature, field and helper checks; internal reflection contract only, not product behaviour");
        return 0;
    }
}
