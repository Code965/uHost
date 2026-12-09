// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Verifies an embedded Authenticode signature with WinVerifyTrust (chain, validity, revocation of the
    /// whole chain as configured by Windows) and checks the signer organization.
    /// </summary>
    public static class AuthenticodeVerifier
    {
        private static readonly Guid ActionGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_WHOLECHAIN = 1;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private sealed class WinTrustFileInfo
        {
            public uint StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>();
            public string? FilePath;
            public IntPtr File = IntPtr.Zero;
            public IntPtr KnownSubject = IntPtr.Zero;
        }

        [StructLayout(LayoutKind.Sequential)]
        private sealed class WinTrustData
        {
            public uint StructSize = (uint)Marshal.SizeOf<WinTrustData>();
            public IntPtr PolicyCallbackData = IntPtr.Zero;
            public IntPtr SipClientData = IntPtr.Zero;
            public uint UiChoice = WTD_UI_NONE;
            public uint RevocationChecks = WTD_REVOKE_WHOLECHAIN;
            public uint UnionChoice = WTD_CHOICE_FILE;
            public IntPtr FileInfo;
            public uint StateAction = WTD_STATEACTION_VERIFY;
            public IntPtr StateData = IntPtr.Zero;
            public IntPtr UrlReference = IntPtr.Zero;

            // Offline-friendly: revocation uses cached CRL/OCSP data only, never a network fetch by uHost.
            public uint ProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
            public uint UiContext;
            public IntPtr SignatureSettings = IntPtr.Zero;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, WinTrustData pWVTData);

        /// <summary>Returns null when the file has a valid signature from the expected organization, otherwise the reason.</summary>
        public static string? Verify(string file, string expectedOrganization)
        {
            var fileInfo = new WinTrustFileInfo { FilePath = file };
            var fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            try
            {
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
                var data = new WinTrustData { FileInfo = fileInfoPtr };
                var result = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, data);
                data.StateAction = WTD_STATEACTION_CLOSE;
                _ = WinVerifyTrust(IntPtr.Zero, ActionGenericVerifyV2, data);

                // CERT_E_REVOCATION_FAILURE / CRYPT_E_REVOCATION_OFFLINE: offline machines cannot check revocation;
                // the signature itself is valid, so this is accepted and documented as a residual risk.
                const int CRYPT_E_REVOCATION_OFFLINE = unchecked((int)0x80092013);
                const int CERT_E_REVOCATION_FAILURE = unchecked((int)0x800B010E);
                if (result != 0 && result != CRYPT_E_REVOCATION_OFFLINE && result != CERT_E_REVOCATION_FAILURE)
                {
                    return $"The Authenticode signature is not valid (0x{result:X8}).";
                }
            }
            finally
            {
                Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPtr);
                Marshal.FreeHGlobal(fileInfoPtr);
            }

            try
            {
#pragma warning disable SYSLIB0057 // Only used to read the signer subject after WinVerifyTrust validated the signature.
                using var signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(file));
#pragma warning restore SYSLIB0057
                var organization = signer.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
                var subject = signer.Subject;
                if (!subject.Contains($"O={expectedOrganization}", StringComparison.OrdinalIgnoreCase))
                {
                    return $"The file is signed by '{organization}', not by {expectedOrganization}.";
                }
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                return "The signer certificate cannot be read.";
            }

            return null;
        }
    }
}
