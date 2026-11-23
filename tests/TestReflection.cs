using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;

namespace UsbRecovery
{
    // Typed reflection lookup shared by the compiled test harnesses.
    //
    // Tests reach internal product methods that are not part of the public API.
    // Matching an overload by parameter count (the previous approach) breaks
    // silently whenever an optional parameter is appended: Enumerable.Single
    // either throws an unclear exception or picks a different overload. Looking
    // the method up by parameter types keeps the contract explicit and reports
    // the actual signatures when it changes.
    internal static class TestReflection
    {
        internal const BindingFlags All =
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance;

        internal static MethodInfo Method(Type owner, string name, params Type[] parameterTypes)
        {
            if (owner == null) throw new ArgumentNullException("owner");
            if (name == null) throw new ArgumentNullException("name");
            if (parameterTypes == null) throw new ArgumentNullException("parameterTypes");
            MethodInfo match = owner.GetMethod(name, All, null, parameterTypes, null);
            if (match != null) return match;
            throw new MissingMethodException(
                owner.Name + "." + name + " signature changed: expected (" +
                Describe(parameterTypes) + "); found " + Candidates(owner, name) + ".");
        }

        // Overloads that take a delegate type built at run time cannot be named
        // in a typeof expression, so the caller supplies the types it already
        // holds as objects.
        internal static MethodInfo Method(Type owner, string name, IList<Type> parameterTypes)
        {
            return Method(owner, name, parameterTypes.ToArray());
        }

        internal static FieldInfo Field(Type owner, string name)
        {
            if (owner == null) throw new ArgumentNullException("owner");
            FieldInfo match = owner.GetField(name, All);
            if (match != null) return match;
            throw new MissingFieldException(owner.Name + "." + name + " field changed: found " +
                String.Join(", ", owner.GetFields(All).Select(f => f.Name).ToArray()) + ".");
        }

        internal static Type Type(Assembly assembly, string fullName)
        {
            Type match = assembly == null ? null : assembly.GetType(fullName, false);
            if (match != null) return match;
            throw new TypeLoadException("Type changed: expected " + fullName + " in " +
                (assembly == null ? "a missing assembly" : assembly.GetName().Name) + ".");
        }

        static string Describe(Type[] parameterTypes)
        {
            return String.Join(", ", parameterTypes.Select(t => t == null ? "<null>" : t.Name).ToArray());
        }

        static string Candidates(Type owner, string name)
        {
            MethodInfo[] named = owner.GetMethods(All).Where(m => m.Name == name).ToArray();
            if (named.Length == 0) return "no method with that name";
            return String.Join(" | ", named
                .Select(m => "(" + Describe(m.GetParameters().Select(p => p.ParameterType).ToArray()) + ")")
                .ToArray());
        }
    }
}
