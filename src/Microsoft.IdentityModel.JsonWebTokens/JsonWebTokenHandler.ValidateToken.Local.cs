// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens;
using TokenLogMessages = Microsoft.IdentityModel.Tokens.LogMessages;

namespace Microsoft.IdentityModel.JsonWebTokens
{
    public partial class JsonWebTokenHandler
    {
        // Only JsonWebTokenValidator supplies the snapshotted, acquisition-free parameters used here.
        internal TokenValidationResult ValidateTokenLocally(ReadOnlySpan<char> token, TokenValidationParameters validationParameters, int actorDepth = 0)
        {
            if (token.IsEmpty)
                return new TokenValidationResult { Exception = LogHelper.LogArgumentNullException(nameof(token)), IsValid = false };

            if (token.Length > MaximumTokenSizeInBytes)
                return new TokenValidationResult { Exception = LogHelper.LogExceptionMessage(new ArgumentException(LogHelper.FormatInvariant(TokenLogMessages.IDX10209, LogHelper.MarkAsNonPII(token.Length), LogHelper.MarkAsNonPII(MaximumTokenSizeInBytes)))), IsValid = false };

            JsonWebToken jsonWebToken = null;
            try
            {
                if (actorDepth > JsonWebTokenValidator.MaximumActorDepth)
                    throw LogHelper.LogExceptionMessage(new SecurityTokenValidationException(LogMessages.IDX14320));

                TokenValidationResult readResult = ReadToken(token.ToString(), validationParameters);
                if (!readResult.IsValid)
                    return readResult;

                jsonWebToken = (JsonWebToken)readResult.SecurityToken;
                if (!jsonWebToken.IsEncrypted)
                    return ValidateJWSLocally(jsonWebToken, validationParameters, actorDepth);

                TokenValidationResult innerReadResult = ReadToken(DecryptToken(jsonWebToken, validationParameters, null), validationParameters);
                if (!innerReadResult.IsValid)
                    return innerReadResult;

                TokenValidationResult innerResult = ValidateJWSLocally((JsonWebToken)innerReadResult.SecurityToken, validationParameters, actorDepth);
                return innerResult.IsValid ? CreateEncryptedTokenValidationResult(jsonWebToken, innerResult) : innerResult;
            }
            catch (Exception ex) when (ex is SecurityTokenException || ex is ArgumentException || ex is FormatException || ex is CryptographicException)
            {
                return new TokenValidationResult
                {
                    Exception = ex,
                    IsValid = false,
                    TokenOnFailedValidation = validationParameters.IncludeTokenOnFailedValidation ? jsonWebToken : null
                };
            }
        }

        private TokenValidationResult ValidateJWSLocally(JsonWebToken token, TokenValidationParameters validationParameters, int actorDepth)
        {
            if (!validationParameters.ValidateSignatureLast)
                ValidateSignatureAndIssuerSecurityKey(token, validationParameters, null);

            ValidateTokenLifetimeAndAudience(token, validationParameters);
            string issuer = Validators.ValidateIssuerWithConfiguration(token.Issuer, token, validationParameters, null);

            if (validationParameters.ValidateActor && !string.IsNullOrWhiteSpace(token.Actor))
            {
                TokenValidationResult actorResult = ValidateTokenLocally(token.Actor.AsSpan(), validationParameters.ActorValidationParameters ?? validationParameters, actorDepth + 1);
                if (!actorResult.IsValid)
                    return actorResult;
            }

            TokenValidationResult result = CreateTokenValidationResult(token, validationParameters, issuer);
            if (validationParameters.ValidateSignatureLast)
                ValidateSignatureAndIssuerSecurityKey(token, validationParameters, null);

            return result;
        }
    }
}
