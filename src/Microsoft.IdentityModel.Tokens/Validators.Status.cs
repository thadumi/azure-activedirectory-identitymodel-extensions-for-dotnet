// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using Microsoft.IdentityModel.Logging;

namespace Microsoft.IdentityModel.Tokens
{
    public static partial class Validators
    {
        internal static bool IsAlgorithmAllowed(string algorithm, TokenValidationParameters parameters)
        {
            if (parameters.ValidAlgorithms == null)
                return true;

            bool hasAlgorithms = false;
            foreach (string allowed in parameters.ValidAlgorithms)
            {
                hasAlgorithms = true;
                if (string.Equals(algorithm, allowed, StringComparison.Ordinal))
                    return true;
            }

            return !hasAlgorithms;
        }

        internal static bool IsTokenTypeAllowed(string type, TokenValidationParameters parameters)
        {
            if (parameters.ValidTypes == null)
                return true;

            bool hasTypes = false;
            foreach (string allowed in parameters.ValidTypes)
            {
                hasTypes = true;
                if (!string.IsNullOrEmpty(type) && string.Equals(type, allowed, StringComparison.Ordinal))
                    return true;
            }

            return !hasTypes;
        }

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

        internal static TokenValidationStatusFlags GetAudienceValidationStatus(IReadOnlyList<string> audiences, TokenValidationParameters parameters)
        {
            if (!parameters.ValidateAudience)
                return TokenValidationStatusFlags.NoError;

            if (audiences == null)
                return TokenValidationStatusFlags.InvalidAudience;

            if (!parameters.RequireAudience && audiences.Count == 0)
                return TokenValidationStatusFlags.NoError;

            if (parameters.ValidAudiences == null)
                return AudienceIsValid(audiences, parameters, new[] { parameters.ValidAudience })
                        ? TokenValidationStatusFlags.NoError
                        : TokenValidationStatusFlags.InvalidAudience;

            if (string.IsNullOrWhiteSpace(parameters.ValidAudience))
                return AudienceIsValid(audiences, parameters, parameters.ValidAudiences)
                        ? TokenValidationStatusFlags.NoError
                        : TokenValidationStatusFlags.InvalidAudience;

            var allowed = new List<string>(parameters.ValidAudiences) { parameters.ValidAudience };

            return AudienceIsValid(audiences, parameters, allowed)
                    ? TokenValidationStatusFlags.NoError
                    : TokenValidationStatusFlags.InvalidAudience;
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
