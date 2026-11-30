// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.JsonWebTokens
{
    /// <summary>
    /// Synchronously validates JSON Web Tokens using explicitly supplied issuers, audiences, and keys.
    /// </summary>
    /// <remarks>
    /// Construct once and reuse for concurrent validations. Settings and collections are copied during construction;
    /// key objects and their cryptographic resources remain caller-owned and must remain usable and unmodified.
    /// This validator does not retrieve metadata, request refresh, or manage last-known-good configurations.
    /// Publish a replacement validator when trusted configuration changes.
    /// </remarks>
    public sealed class JsonWebTokenValidator
    {
        internal const int MaximumActorDepth = 32;
        private readonly JsonWebTokenHandler _handler;
        private readonly TokenValidationParameters _validationParameters;

        /// <summary>
        /// Creates a validator from local validation settings, without retrieving configuration.
        /// </summary>
        /// <param name="validationParameters">The issuers, audiences, keys, and validation rules to snapshot.</param>
        /// <param name="maximumTokenSizeInBytes">The maximum token length, using the same limit convention as <see cref="TokenHandler.MaximumTokenSizeInBytes"/>.</param>
        /// <exception cref="ArgumentNullException"><paramref name="validationParameters"/> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="maximumTokenSizeInBytes"/> is not positive.</exception>
        /// <exception cref="NotSupportedException">Settings require configuration acquisition, custom validation callbacks, replay storage, or derived parameter behavior.</exception>
        /// <exception cref="ArgumentException">Actor validation parameters are cyclic or exceed 32 nested parameter sets.</exception>
        /// <remarks>
        /// Custom cryptographic providers are caller-controlled and remain responsible for their own execution behavior.
        /// Existing handlers continue to support configuration managers, callbacks, and replay caches.
        /// </remarks>
        public JsonWebTokenValidator(TokenValidationParameters validationParameters, int maximumTokenSizeInBytes = TokenValidationParameters.DefaultMaximumTokenSizeInBytes)
        {
            if (validationParameters is null)
                throw LogHelper.LogArgumentNullException(nameof(validationParameters));

            if (maximumTokenSizeInBytes <= 0)
                throw LogHelper.LogExceptionMessage(new ArgumentOutOfRangeException(nameof(maximumTokenSizeInBytes)));

            ValidateParameters(validationParameters, new HashSet<TokenValidationParameters>());
            _validationParameters = new SnapshotValidationParameters(validationParameters);
            CopyTimeProviders(validationParameters, _validationParameters);
            _handler = new JsonWebTokenHandler
            {
                MaximumTokenSizeInBytes = maximumTokenSizeInBytes,
                MapInboundClaims = false,
                TelemetryClient = Telemetry.NullTelemetryClient.Instance
            };
        }

        /// <summary>
        /// Validates a JWS or a JWE synchronously against the settings captured at construction.
        /// </summary>
        /// <param name="token">The token in compact serialization format.</param>
        /// <returns>A value result whose <see cref="JsonWebTokenValidationResult.IsValid"/> must be checked before using its claims.</returns>
        /// <remarks>
        /// Expected token rejections are returned as <see cref="TokenValidationStatusFlags"/>, without exception objects.
        /// Validation rules do not throw for rejection. Parser and cryptographic adapters translate expected backend
        /// exceptions into statuses; unexpected provider faults and runtime failures may still propagate.
        /// No asynchronous validation or configuration acquisition is invoked, including for actor tokens.
        /// Actor validation is limited to 32 nested tokens. The input memory must remain usable and unmodified
        /// while any returned token is in use. Parsing and cryptographic buffers still allocate;
        /// memory-backed input does not imply allocation-free validation.
        /// Claim requirements remain those of the enabled built-in checks; sub, jti, and future iat values are not validated.
        /// Critical-header extensions, replay/revocation checks, and custom validation callbacks are not evaluated by this core.
        /// Existing JWE backends may conceal provider or key-unwrapping failures behind DecryptionFailed;
        /// the validator does not infer a more specific cause from exception messages.
        /// </remarks>
        public JsonWebTokenValidationResult ValidateToken(ReadOnlyMemory<char> token)
        {
            return _handler.ValidateTokenLocally(token, _validationParameters);
        }

        /// <summary>Validates a compact token using its string-backed memory without copying the input.</summary>
        /// <param name="token">The token in compact serialization format.</param>
        /// <returns>A result whose IsValid property must be checked before using its claims.</returns>
        public JsonWebTokenValidationResult ValidateToken(string token) => ValidateToken(token.AsMemory());

        /// <summary>Validates a compact token after copying the span into owned character memory.</summary>
        /// <param name="token">The token in compact serialization format.</param>
        /// <returns>A result whose IsValid property must be checked before using its claims.</returns>
        /// <remarks>A span cannot be retained by the returned token. Prefer the string or ReadOnlyMemory overload to avoid this input copy.</remarks>
        public JsonWebTokenValidationResult ValidateToken(ReadOnlySpan<char> token)
        {
            if (token.Length > _handler.MaximumTokenSizeInBytes)
                return new JsonWebTokenValidationResult(TokenValidationStatusFlags.TokenTooLarge);

            return ValidateToken(token.ToArray().AsMemory());
        }

        private static void ValidateParameters(TokenValidationParameters parameters, HashSet<TokenValidationParameters> ancestors)
        {
            if (!ancestors.Add(parameters) || ancestors.Count > MaximumActorDepth + 1)
                throw LogHelper.LogExceptionMessage(new ArgumentException(LogMessages.IDX14321, nameof(parameters)));

            if (parameters.GetType() != typeof(TokenValidationParameters))
                ThrowUnsupported(nameof(TokenValidationParameters));

            Reject(parameters.ConfigurationManager, nameof(parameters.ConfigurationManager));
            Reject(parameters.AlgorithmValidator, nameof(parameters.AlgorithmValidator));
            Reject(parameters.AudienceValidator, nameof(parameters.AudienceValidator));
            Reject(parameters.IssuerSigningKeyResolver, nameof(parameters.IssuerSigningKeyResolver));
            Reject(parameters.IssuerSigningKeyResolverUsingConfiguration, nameof(parameters.IssuerSigningKeyResolverUsingConfiguration));
            Reject(parameters.IssuerSigningKeyValidator, nameof(parameters.IssuerSigningKeyValidator));
            Reject(parameters.IssuerSigningKeyValidatorUsingConfiguration, nameof(parameters.IssuerSigningKeyValidatorUsingConfiguration));
            Reject(parameters.IssuerValidator, nameof(parameters.IssuerValidator));
            Reject(parameters.IssuerValidatorAsync, nameof(parameters.IssuerValidatorAsync));
            Reject(parameters.IssuerValidatorUsingConfiguration, nameof(parameters.IssuerValidatorUsingConfiguration));
            Reject(parameters.LifetimeValidator, nameof(parameters.LifetimeValidator));
            Reject(parameters.SignatureValidator, nameof(parameters.SignatureValidator));
            Reject(parameters.SignatureValidatorUsingConfiguration, nameof(parameters.SignatureValidatorUsingConfiguration));
            Reject(parameters.TokenDecryptionKeyResolver, nameof(parameters.TokenDecryptionKeyResolver));
            Reject(parameters.TokenReader, nameof(parameters.TokenReader));
            Reject(parameters.TokenReplayCache, nameof(parameters.TokenReplayCache));
            Reject(parameters.TokenReplayValidator, nameof(parameters.TokenReplayValidator));
            Reject(parameters.TransformBeforeSignatureValidation, nameof(parameters.TransformBeforeSignatureValidation));
            Reject(parameters.TypeValidator, nameof(parameters.TypeValidator));
            Reject(parameters.TryReadJwtClaim, nameof(parameters.TryReadJwtClaim));
            Reject(parameters.NameClaimTypeRetriever, nameof(parameters.NameClaimTypeRetriever));
            Reject(parameters.RoleClaimTypeRetriever, nameof(parameters.RoleClaimTypeRetriever));
            Reject(parameters.ActClaimRetriever, nameof(parameters.ActClaimRetriever));

            if (parameters.ValidateTokenReplay)
                ThrowUnsupported(nameof(parameters.ValidateTokenReplay));

            if (parameters.RefreshBeforeValidation)
                ThrowUnsupported(nameof(parameters.RefreshBeforeValidation));

            if (parameters.ValidateWithLKG)
                ThrowUnsupported(nameof(parameters.ValidateWithLKG));

            if (parameters.ActorValidationParameters != null)
                ValidateParameters(parameters.ActorValidationParameters, ancestors);

            ancestors.Remove(parameters);
        }

        private static void Reject(object value, string name)
        {
            if (value != null)
                ThrowUnsupported(name);
        }

        private static void ThrowUnsupported(string name)
        {
            throw LogHelper.LogExceptionMessage(new NotSupportedException(LogHelper.FormatInvariant(LogMessages.IDX14319, LogHelper.MarkAsNonPII(name))));
        }

        private static void CopyTimeProviders(TokenValidationParameters source, TokenValidationParameters target)
        {
            target.TimeProvider = source.TimeProvider;
            if (source.ActorValidationParameters != null)
                CopyTimeProviders(source.ActorValidationParameters, target.ActorValidationParameters);
        }

        private sealed class SnapshotValidationParameters : TokenValidationParameters
        {
            internal SnapshotValidationParameters(TokenValidationParameters parameters) : base(parameters)
            {
            }
        }
    }
}
