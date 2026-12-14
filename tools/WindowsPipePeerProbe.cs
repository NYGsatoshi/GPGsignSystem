// Disposable Windows CI fixture only. No live endpoint, state, credentials,
// production requests, or privilege changes. Inspect an identification-level
// peer on the current thread and require restoration before returning.
using System;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class GpgsignPipePeerProbe
{
    private const uint ClientAccess = 0x0012019b;
    private const uint OpenExisting = 3;
    private const uint IdentificationSqos = 0x00110000;
    private const uint TokenQuery = 8;
    private const int ErrorNoToken = 1008;
    private const byte FixtureByte = 0x5a;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode,
        ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string name, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteFile(SafeFileHandle file, byte[] buffer,
        uint count, out uint written, IntPtr overlapped);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentThread();

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenThreadToken(IntPtr thread, uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool openAsSelf, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ImpersonateNamedPipeClient(SafePipeHandle pipe);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RevertToSelf();

    private static void RequireNoThreadToken()
    {
        bool opened = OpenThreadToken(GetCurrentThread(), TokenQuery, true, out var token);
        int error = Marshal.GetLastWin32Error();
        using (token)
        {
            if (opened || error != ErrorNoToken)
                throw new InvalidOperationException("Expected no thread token");
        }
    }

    private static void RestoreOrExit()
    {
        // A failed restoration is fatal to the isolated probe process. Never
        // return to the PowerShell caller under an uncertain security context.
        if (!RevertToSelf())
            Environment.Exit(90);
        try
        {
            RequireNoThreadToken();
        }
        catch
        {
            Environment.Exit(91);
        }
    }

    private sealed class FixtureRejectedException : Exception { }

    public sealed class Observation
    {
        public string Owner { get; }
        public string Logon { get; }
        public uint Attributes { get; }
        public uint Session { get; }
        public int Level { get; }
        public bool Rejected { get; internal set; }
        public bool Restored { get; internal set; }

        internal Observation(WindowsIdentity identity, GpgsignPipeTokenProbe.Projection projection)
        {
            Owner = identity.User.Value;
            Logon = projection.Logon;
            Attributes = projection.Attributes;
            Session = projection.Session;
            Level = (int)identity.ImpersonationLevel;
        }
    }

    public static Observation Probe(NamedPipeServerStream server, string name,
        bool rejectAfterProjection)
    {
        const string prefix = "gpgsign-peer-test-";
        if (!name.StartsWith(prefix, StringComparison.Ordinal)
            || !Guid.TryParseExact(name.Substring(prefix.Length), "N", out _)
            || server.IsConnected)
            throw new InvalidOperationException("Invalid disposable peer fixture");

        RequireNoThreadToken();
        using (SafeFileHandle client = CreateFileW(@"\\.\pipe\" + name,
            ClientAccess, 0, IntPtr.Zero, OpenExisting, IdentificationSqos, IntPtr.Zero))
        {
            if (client.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                server.WaitForConnectionAsync(deadline.Token).GetAwaiter().GetResult();
                if (!server.IsConnected)
                    throw new InvalidOperationException("Expected disposable connection");
                if (!WriteFile(client, new byte[] { FixtureByte }, 1, out uint written, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (written != 1)
                    throw new InvalidOperationException("Incomplete fixture write");
                byte[] received = new byte[1];
                int count = server.ReadAsync(received, 0, 1, deadline.Token)
                    .GetAwaiter().GetResult();
                if (count != 1 || received[0] != FixtureByte)
                    throw new InvalidOperationException("Unexpected fixture byte");
            }

            Observation observation = null;
            bool rejected = false;
            try
            {
                if (!ImpersonateNamedPipeClient(server.SafePipeHandle))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    // Synchronous query-only section. The explicit thread
                    // token check and identification level prohibit fallback
                    // to the process identity. No async, callbacks or I/O here.
                    bool opened = OpenThreadToken(GetCurrentThread(), TokenQuery, true,
                        out var token);
                    int error = Marshal.GetLastWin32Error();
                    using (token)
                    {
                        if (!opened)
                            throw new Win32Exception(error);
                        if (token.IsInvalid)
                            throw new InvalidOperationException("Invalid peer token");
                        using (WindowsIdentity identity =
                            WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
                        {
                            if (identity.ImpersonationLevel != TokenImpersonationLevel.Identification)
                                throw new InvalidOperationException("Unexpected peer token level");
                            observation = new Observation(identity, GpgsignPipeTokenProbe.ReadCurrent());
                        }
                    }
                    if (rejectAfterProjection)
                        throw new FixtureRejectedException();
                }
                finally
                {
                    RestoreOrExit();
                }
            }
            catch (FixtureRejectedException) when (rejectAfterProjection)
            {
                rejected = true;
            }

            RequireNoThreadToken();
            if (observation == null || rejected != rejectAfterProjection)
                throw new InvalidOperationException("Incomplete peer fixture");
            observation.Restored = true;
            observation.Rejected = rejected;
            return observation;
        }
    }
}
