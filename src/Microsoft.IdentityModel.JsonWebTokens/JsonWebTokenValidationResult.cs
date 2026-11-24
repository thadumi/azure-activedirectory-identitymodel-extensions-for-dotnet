// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.JsonWebTokens
{
    /// <summary>A status-based validation result that does not retain exceptions.</summary>
    /// <remarks>A default value is not validated. Failure-path token data is always untrusted.</remarks>
    [SuppressMessage("Performance", "CA1815:Override equals and operator equals on value types", Justification = "Validation outcomes contain token references and do not define value equality. Compare Status explicitly.")]
    public readonly struct JsonWebTokenValidationResult
    {
        private readonly bool _completed;
        private readonly TokenValidationStatusFlags _status;
        private readonly TokenValidationResult _validatedResult;

        internal JsonWebTokenValidationResult(TokenValidationStatusFlags status, JsonWebToken failedToken = null)
        {
            _completed = true;
            _status = status;
            _validatedResult = null;
            TokenOnFailedValidation = failedToken;
        }

        internal JsonWebTokenValidationResult(TokenValidationResult validatedResult)
        {
            _completed = validatedResult.IsValid;
            _status = TokenValidationStatusFlags.NoError;
            _validatedResult = validatedResult;
            TokenOnFailedValidation = null;
        }

        /// <summary>Gets the rejection facts, or <see cref="TokenValidationStatusFlags.NoError"/> after successful validation.</summary>
        public TokenValidationStatusFlags Status => _completed ? _status : TokenValidationStatusFlags.NotValidated;

        /// <summary>Gets whether every required validation check succeeded.</summary>
        public bool IsValid => Status == TokenValidationStatusFlags.NoError;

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
