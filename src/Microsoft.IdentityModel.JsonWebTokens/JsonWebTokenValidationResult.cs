// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.JsonWebTokens
{
    /// <summary>A status-based validation result that does not retain exceptions.</summary>
    /// <remarks>A default value has no recorded failures but is not valid. Always check IsValid before using token data. Failure-path token data is always untrusted.</remarks>
    [SuppressMessage("Performance", "CA1815:Override equals and operator equals on value types", Justification = "Validation outcomes contain token references and do not define value equality. Inspect IsValid and StatusFlags explicitly.")]
    public readonly struct JsonWebTokenValidationResult
    {
        private readonly TokenValidationResult _validatedResult;

        internal JsonWebTokenValidationResult(TokenValidationStatusFlags statusFlags, JsonWebToken failedToken = null)
        {
            IsValid = statusFlags == TokenValidationStatusFlags.NoError;
            StatusFlags = statusFlags;
            _validatedResult = null;
            TokenOnFailedValidation = failedToken;
        }

        internal JsonWebTokenValidationResult(TokenValidationResult validatedResult)
        {
            IsValid = validatedResult.IsValid;
            StatusFlags = TokenValidationStatusFlags.NoError;
            _validatedResult = validatedResult;
            TokenOnFailedValidation = null;
        }

        /// <summary>Gets the recorded failures. NoError alone does not establish validity; check IsValid.</summary>
        [CLSCompliant(false)]
        public TokenValidationStatusFlags StatusFlags { get; }

        /// <summary>Gets whether validation succeeded. A default result is not valid, even though its StatusFlags are NoError.</summary>
        public bool IsValid { get; }

        /// <summary>Gets the validated token, or null on rejection.</summary>
        public JsonWebToken SecurityToken => _validatedResult?.SecurityToken as JsonWebToken;

        /// <summary>Gets optional parsed, untrusted token data on rejection. Parsing or decryption failures may leave it unavailable.</summary>
        public JsonWebToken TokenOnFailedValidation { get; }

        /// <summary>Gets lazily materialized claims after successful validation, or null on rejection.</summary>
        public IDictionary<string, object> Claims => _validatedResult?.Claims;

        /// <summary>Gets the lazily materialized identity after successful validation, or null on rejection.</summary>
        public ClaimsIdentity ClaimsIdentity => _validatedResult?.ClaimsIdentity;

        /// <summary>Gets the validated token type, or null on rejection.</summary>
        public string TokenType => _validatedResult?.TokenType;

        internal TokenValidationResult ValidatedResult => _validatedResult;
    }
}
