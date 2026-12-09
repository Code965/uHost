// Copyright (c) Lex Li. All rights reserved.
//
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace JexusManager.AppCmd
{
    public static class Program
    {
        public static int Main(string[] args)
        {
            // uHost: the command line tool applies exactly the same security policy as the desktop application
            // (enterprise policy + user rules). It is non-interactive, so anything not already authorized is denied.
            JexusManager.LogHelper.Initialize(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
            UrbiStat.uHost.Security.SecurityContext.Current = new UrbiStat.uHost.Security.SecurityContext(new UrbiStat.uHost.Security.SecurityPaths());
            UrbiStat.uHost.Security.SecurityContext.Current.Audit.Write("Cli.Start", UrbiStat.uHost.Security.AuditSeverity.Information, "appcmd", UrbiStat.uHost.Security.AuditOutcome.Success, string.Join(" ", args));
            return AppCmdEngine.Run(args);
        }
    }
}
