// Windows CI test oracle only. Read the real test process access token.
// No credential acquisition, token duplication, privilege change or impersonation.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

public static class GpgsignPipeTokenProbe
{
    private const int TokenSessionId = 12;
    private const int TokenLogonSid = 28;
    private const int ErrorInsufficientBuffer = 122;
    private const int MaximumTokenBytes = 4096;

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
