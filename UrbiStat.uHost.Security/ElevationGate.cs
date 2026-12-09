// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;

namespace UrbiStat.uHost.Security
{
    public sealed class ElevationRequest
    {
        public string Operation { get; init; } = string.Empty;

        public string Reason { get; init; } = string.Empty;

        public IReadOnlyList<string> Resources { get; init; } = Array.Empty<string>();
    }

    /// <summary>
    /// Single decision point for any operation that would require administrative rights (UAC "runas").
    /// Disabled by default. When the enterprise policy enables it, the user must still confirm each single
    /// operation, and every request (allowed, refused, cancelled) is audited. It never elevates uHost itself.
    /// </summary>
    public sealed class ElevationGate
    {
        private readonly Func<SecuritySettings> _settings;
        private readonly IAuditLogger _audit;

        public ElevationGate(Func<SecuritySettings> settings, IAuditLogger audit)
        {
            _settings = settings;
            _audit = audit;
        }

        /// <summary>UI confirmation hook; null means "not confirmed".</summary>
        public Func<ElevationRequest, bool>? ConfirmationHandler { get; set; }

        public bool IsEnabled => _settings().AllowElevation;

        public bool Request(ElevationRequest request, out string message)
        {
            var resources = string.Join("; ", request.Resources);
            if (!_settings().AllowElevation)
            {
                message = $"'{request.Operation}' requires administrative rights, which are disabled by the uHost enterprise policy. Ask IT to perform it.";
                _audit.Write("Elevation.Requested", AuditSeverity.Warning, request.Operation, AuditOutcome.Denied, resources, "AllowElevation=false");
                return false;
            }

            var confirmed = ConfirmationHandler?.Invoke(request) ?? false;
            message = confirmed ? string.Empty : "The elevated operation was cancelled.";
            _audit.Write("Elevation.Requested", AuditSeverity.Critical, request.Operation, confirmed ? AuditOutcome.Success : AuditOutcome.Cancelled, resources, request.Reason);
            return confirmed;
        }
    }
}
