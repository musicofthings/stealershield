using System.Runtime.InteropServices;
using StealerShield.Core.Abstractions;

namespace StealerShield.Platform.MacOS.Security;

public sealed class MacPrivilegeChecker : IPrivilegeChecker
{
    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEuid();

    public bool IsElevated() => GetEuid() == 0;

    public string Describe() => IsElevated() ? "root" : $"uid {GetEuid()}";
}
