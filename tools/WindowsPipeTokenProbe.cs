// Windows CI test oracle only. Inspect the current test process token and
// connect only to its disposable pipe. No token duplication, privilege change,
// impersonation, live state or signing authority.
using System;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class GpgsignPipeTokenProbe
{
    private const int TokenSessionId = 12;
    private const int TokenLogonSid = 28;
    private const int ErrorInsufficientBuffer = 122;
    private const int MaximumTokenBytes = 4096;
    private const int ErrorAccessDenied = 5;
    private const uint OpenExisting = 3;
    private const uint GenericWrite = 0x40000000;
    private const uint CreatePipeInstance = 4;
    private const uint IdentificationSqos = 0x00110000;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode,
        ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string name, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    private static SafeFileHandle OpenClient(string path, uint desiredAccess)
    {
        return CreateFileW(path, desiredAccess, 0, IntPtr.Zero,
            OpenExisting, IdentificationSqos, IntPtr.Zero);
    }

    private static int RequireDenied(string path, uint desiredAccess)
    {
        using (SafeFileHandle handle = OpenClient(path, desiredAccess))
        {
            int error = Marshal.GetLastWin32Error();
            if (!handle.IsInvalid)
                throw new InvalidOperationException("Unexpected client access grant");
            if (error != ErrorAccessDenied)
                throw new Win32Exception(error);
            return error;
        }
    }

    public sealed class ClientAccessProjection
    {
        public int GenericWriteError { get; }
        public int CreateInstanceError { get; }
        public bool Connected { get; }

        internal ClientAccessProjection(int genericWriteError, int createInstanceError,
            bool connected)
        {
            GenericWriteError = genericWriteError;
            CreateInstanceError = createInstanceError;
            Connected = connected;
        }
    }

    // The denied attempts must fail with ACCESS_DENIED, not merely PIPE_BUSY
    // or FILE_NOT_FOUND. Run them before the one successful connection.
    public static ClientAccessProjection CheckClientAccess(
        NamedPipeServerStream server, string name, uint desiredAccess)
    {
        const string prefix = "gpgsign-policy-test-";
        if (!name.StartsWith(prefix, StringComparison.Ordinal)
            || !Guid.TryParseExact(name.Substring(prefix.Length), "N", out _)
            || server.IsConnected || (desiredAccess & CreatePipeInstance) != 0)
            throw new InvalidOperationException("Invalid disposable pipe probe");

        string path = @"\\.\pipe\" + name;
        int generic = RequireDenied(path, desiredAccess | GenericWrite);
        int instance = RequireDenied(path, desiredAccess | CreatePipeInstance);
        using (SafeFileHandle client = OpenClient(path, desiredAccess))
        {
            int error = Marshal.GetLastWin32Error();
            if (client.IsInvalid)
                throw new Win32Exception(error);
            // Complete the actual server-side connection while the client
            // handle is alive. No application bytes or impersonation.
            using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                server.WaitForConnectionAsync(deadline.Token).GetAwaiter().GetResult();
            if (!server.IsConnected)
                throw new InvalidOperationException("Expected actual test connection");
            return new ClientAccessProjection(generic, instance, server.IsConnected);
        }
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle token, int informationClass, IntPtr buffer,
        int bufferLength, out int returnLength);

    public sealed class Projection
    {
        public string Logon { get; }
        public uint Attributes { get; }
        public uint Session { get; }

        internal Projection(string logon, uint attributes, uint session)
        {
            Logon = logon;
            Attributes = attributes;
            Session = session;
        }
    }

    private static T Read<T>(SafeAccessTokenHandle token, int informationClass,
        Func<IntPtr, int, T> decode)
    {
        if (token.IsInvalid || token.IsClosed)
            throw new InvalidOperationException("Invalid test token handle");

        bool sized = GetTokenInformation(token, informationClass, IntPtr.Zero, 0, out int size);
        int error = Marshal.GetLastWin32Error();
        if (sized || error != ErrorInsufficientBuffer)
            throw new Win32Exception(error);
        if (size < 4 || size > MaximumTokenBytes)
            throw new InvalidOperationException("Token information length out of bounds");

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(token, informationClass, buffer, size, out int written))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (written < 4 || written > size)
                throw new InvalidOperationException("Invalid token information length");
            return decode(buffer, written);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static Projection ReadCurrent()
    {
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
        {
            SafeAccessTokenHandle token = identity.AccessToken;
            // TOKEN_GROUPS: DWORD count; then an aligned SID_AND_ATTRIBUTES.
            // The SID pointer must be inside the returned allocation.
            var logon = Read(token, TokenLogonSid, (buffer, length) =>
            {
                int first = IntPtr.Size;
                int entryEnd = first + 2 * IntPtr.Size;
                if (length < entryEnd || Marshal.ReadInt32(buffer) != 1)
                    throw new InvalidOperationException("Expected one token logon group");
                IntPtr sid = Marshal.ReadIntPtr(buffer, first);
                uint attributes = unchecked((uint)Marshal.ReadInt32(buffer, first + IntPtr.Size));
                long offset = checked(sid.ToInt64() - buffer.ToInt64());
                if (offset < entryEnd || offset > length - 8)
                    throw new InvalidOperationException("Logon SID pointer outside token buffer");
                int count = Marshal.ReadByte(sid, 1);
                int sidLength = 8 + 4 * count;
                if (Marshal.ReadByte(sid, 0) != 1 || count < 1 || count > 15
                    || sidLength > length - offset)
                    throw new InvalidOperationException("Invalid token logon SID extent");

                byte[] bytes = new byte[sidLength];
                Marshal.Copy(sid, bytes, 0, sidLength);
                return new { Sid = new SecurityIdentifier(bytes, 0).Value, Attributes = attributes };
            });
            uint session = Read(token, TokenSessionId, (buffer, length) =>
            {
                if (length != 4)
                    throw new InvalidOperationException("Unexpected token session length");
                return unchecked((uint)Marshal.ReadInt32(buffer));
            });
            return new Projection(logon.Sid, logon.Attributes, session);
        }
    }
}
