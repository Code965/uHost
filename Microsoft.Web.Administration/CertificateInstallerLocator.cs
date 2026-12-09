using System;
using System.IO;

namespace Microsoft.Web.Administration
{
    /// <summary>
    /// Locates the privileged helper (CertificateInstaller.exe).
    /// </summary>
    /// <remarks>
    /// uHost: the helper is resolved ONLY from the application installation folder. The upstream version also
    /// searched the current working directory and relative build folders, which allowed a planted executable in
    /// the working directory to be launched with "runas" (elevation hijacking).
    /// </remarks>
    public static class CertificateInstallerLocator
    {
        public static string FileName
        {
            get { return FindMainHelper("certificateinstaller.exe"); }
        }

        public static string AlternativeFileName
        {
            get { return FindMainHelper("certificateinstaller.x64.exe"); }
        }

        private static string FindMainHelper(string executable)
        {
            var path = Path.Combine(AppContext.BaseDirectory, executable);
            return File.Exists(path) ? path : null;
        }
    }
}
