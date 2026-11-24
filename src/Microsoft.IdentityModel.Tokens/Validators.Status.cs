// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.IdentityModel.Logging;

namespace Microsoft.IdentityModel.Tokens
{
    public static partial class Validators
    {
        internal static bool IsAlgorithmAllowed(string algorithm, TokenValidationParameters parameters) =>
            parameters.ValidAlgorithms == null || !parameters.ValidAlgorithms.Any() || parameters.ValidAlgorithms.Contains(algorithm, StringComparer.Ordinal);

        internal static bool IsTokenTypeAllowed(string type, TokenValidationParameters parameters) =>
            parameters.ValidTypes == null || !parameters.ValidTypes.Any() || (!string.IsNullOrEmpty(type) && parameters.ValidTypes.Contains(type, StringComparer.Ordinal));

        internal static bool IsIssuerAllowed(string issuer, TokenValidationParameters parameters, BaseConfiguration configuration, bool logInvalidEntries = false)
        {
            if (string.IsNullOrWhiteSpace(issuer))
                return false;

            if (string.Equals(issuer, configuration?.Issuer, StringComparison.Ordinal) || string.Equals(issuer, parameters.ValidIssuer, StringComparison.Ordinal))
                return true;

            if (parameters.ValidIssuers != null)
            {
                foreach (string value in parameters.ValidIssuers)
                {
                    if (string.IsNullOrEmpty(value))
                    {
                        if (logInvalidEntries)
                            LogHelper.LogInformation(LogMessages.IDX10262);

                        continue;
                    }

                    if (string.Equals(value, issuer, StringComparison.Ordinal))
                        return true;
                }
            }

            return false;
        }

        internal static TokenValidationStatusFlags GetAudienceValidationStatus(IEnumerable<string> audiences, TokenValidationParameters parameters)
        {
            if (!parameters.ValidateAudience)
                return TokenValidationStatusFlags.NoError;

            if (audiences == null)
                return TokenValidationStatusFlags.InvalidAudience;

            if (!parameters.RequireAudience && !audiences.Any())
                return TokenValidationStatusFlags.NoError;

            IEnumerable<string> allowed = parameters.ValidAudiences;
            if (allowed == null)
                allowed = new[] { parameters.ValidAudience };
            else if (!string.IsNullOrWhiteSpace(parameters.ValidAudience))
                allowed = allowed.Concat(new[] { parameters.ValidAudience });

            return AudienceIsValid(audiences, parameters, allowed) ? TokenValidationStatusFlags.NoError : TokenValidationStatusFlags.InvalidAudience;
        }

        internal static TokenValidationStatusFlags GetLifetimeValidationStatus(DateTime? notBefore, DateTime? expires, TokenValidationParameters parameters, out DateTime utcNow)
        {
            utcNow = default;
            if (!expires.HasValue && parameters.RequireExpirationTime)
                return TokenValidationStatusFlags.MissingExpiration;

            if (notBefore.HasValue && expires.HasValue && notBefore.Value > expires.Value)
                return TokenValidationStatusFlags.InvalidLifetime;

            utcNow = parameters.TimeProvider.GetUtcNow().UtcDateTime;
            if (notBefore.HasValue && notBefore.Value > DateTimeUtil.Add(utcNow, parameters.ClockSkew))
                return TokenValidationStatusFlags.NotYetValid;

            if (expires.HasValue && expires.Value < DateTimeUtil.Add(utcNow, parameters.ClockSkew.Negate()))
                return TokenValidationStatusFlags.Expired;

            return TokenValidationStatusFlags.NoError;
        }
    }
}
