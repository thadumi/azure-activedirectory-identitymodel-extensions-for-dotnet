// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.JsonWebTokens
{
    public partial class JsonWebTokenHandler
    {
        // Only JsonWebTokenValidator supplies the snapshotted, acquisition-free parameters used here.
        internal JsonWebTokenValidationResult ValidateTokenLocally(ReadOnlySpan<char> token, TokenValidationParameters parameters, int actorDepth = 0)
        {
            if (token.IsEmpty)
                return LocalFailure(TokenValidationStatusFlags.MalformedToken, null, parameters);

            if (token.Length > MaximumTokenSizeInBytes)
                return LocalFailure(TokenValidationStatusFlags.TokenTooLarge, null, parameters);

            if (actorDepth > JsonWebTokenValidator.MaximumActorDepth)
                return LocalFailure(TokenValidationStatusFlags.ActorNestingTooDeep, null, parameters);

            TokenValidationStatusFlags status = ReadLocalToken(token, out LocalTokenData data);
            if (status != TokenValidationStatusFlags.NoError)
                return LocalFailure(status, data.Token, parameters);

            if (!data.Token.IsEncrypted)
                return ValidateJWSLocally(in data, parameters, actorDepth);

            if (!Validators.IsAlgorithmAllowed(data.Token.Enc, parameters))
                return LocalFailure(TokenValidationStatusFlags.AlgorithmNotAllowed, data.Token, parameters);

            status = DecryptLocalToken(data.Token, parameters, out string plaintext);
            if (status != TokenValidationStatusFlags.NoError)
                return LocalFailure(status, data.Token, parameters);

            if (plaintext.Length > MaximumTokenSizeInBytes)
                return LocalFailure(TokenValidationStatusFlags.TokenTooLarge, data.Token, parameters);

            status = ReadLocalToken(plaintext.AsSpan(), out LocalTokenData inner);
            if (status != TokenValidationStatusFlags.NoError)
                return LocalFailure(status, data.Token, parameters);

            if (inner.Token.IsEncrypted)
                return LocalFailure(TokenValidationStatusFlags.MalformedToken, data.Token, parameters);

            data.Token.InnerToken = inner.Token;
            data.Token.Payload = inner.Token.Payload;
            JsonWebTokenValidationResult innerResult = ValidateJWSLocally(in inner, parameters, actorDepth);
            return innerResult.IsValid
                ? new JsonWebTokenValidationResult(CreateEncryptedTokenValidationResult(data.Token, innerResult.ValidatedResult))
                : LocalFailure(innerResult.StatusFlags, data.Token, parameters);
        }

        private JsonWebTokenValidationResult ValidateJWSLocally(in LocalTokenData data, TokenValidationParameters parameters, int actorDepth)
        {
            TokenValidationStatusFlags status;
            if (!parameters.ValidateSignatureLast)
            {
                status = ValidateLocalSignature(in data, parameters);
                if (status != TokenValidationStatusFlags.NoError)
                    return LocalFailure(status, data.Token, parameters);
            }

            if (parameters.ValidateLifetime)
            {
                status = Validators.GetLifetimeValidationStatus(data.NotBefore, data.Expires, parameters, out _);
                if (status != TokenValidationStatusFlags.NoError)
                    return LocalFailure(status, data.Token, parameters);
            }

            status = Validators.GetAudienceValidationStatus(data.Audiences, parameters);
            if (status != TokenValidationStatusFlags.NoError)
                return LocalFailure(data.HasAudience ? status : TokenValidationStatusFlags.MissingRequiredClaim, data.Token, parameters);

            if (parameters.ValidateIssuer && !Validators.IsIssuerAllowed(data.Issuer, parameters, null))
                return LocalFailure(data.HasIssuer ? TokenValidationStatusFlags.InvalidIssuer : TokenValidationStatusFlags.MissingRequiredClaim, data.Token, parameters);

            if (parameters.ValidateActor && !string.IsNullOrWhiteSpace(data.Actor))
            {
                JsonWebTokenValidationResult actor = ValidateTokenLocally(data.Actor.AsSpan(), parameters.ActorValidationParameters ?? parameters, actorDepth + 1);
                if (!actor.IsValid)
                    return LocalFailure(TokenValidationStatusFlags.InvalidActor | actor.StatusFlags, data.Token, parameters);
            }

            if (!Validators.IsTokenTypeAllowed(data.Type, parameters))
                return LocalFailure(data.HasTokenType ? TokenValidationStatusFlags.InvalidTokenType : TokenValidationStatusFlags.MissingTokenType, data.Token, parameters);

            if (parameters.ValidateSignatureLast)
            {
                status = ValidateLocalSignature(in data, parameters);
                if (status != TokenValidationStatusFlags.NoError)
                    return LocalFailure(status, data.Token, parameters);
            }

            return new JsonWebTokenValidationResult(CreateTokenValidationResult(data.Token, parameters, data.Issuer, data.Type));
        }

        private static TokenValidationStatusFlags ValidateLocalSignature(in LocalTokenData data, TokenValidationParameters parameters)
        {
            if (!data.Token.IsSigned)
                return parameters.RequireSignedTokens ? TokenValidationStatusFlags.UnsignedToken : TokenValidationStatusFlags.NoError;

            if (!Validators.IsAlgorithmAllowed(data.Algorithm, parameters))
                return TokenValidationStatusFlags.AlgorithmNotAllowed;

            SecurityKey matchingKey = JwtTokenUtilities.ResolveTokenSigningKey(data.Kid, data.X5t, parameters, null);
            IEnumerable<SecurityKey> keys;
            if (matchingKey != null)
                keys = new[] { matchingKey };
            else if (parameters.TryAllIssuerSigningKeys)
                keys = JwtTokenUtilities.ConcatSigningKeys(parameters);
            else
                return TokenValidationStatusFlags.SigningKeyNotFound;

            TokenValidationStatusFlags failure = TokenValidationStatusFlags.NoError;
            byte[] message = Encoding.UTF8.GetBytes(data.Token.EncodedToken.Substring(0, data.Token.Dot2));
            foreach (SecurityKey key in keys)
            {
                if (key == null)
                    continue;

                TokenValidationStatusFlags status = VerifyLocalSignature(message, data.Signature, data.Algorithm, key, parameters);
                if (status != TokenValidationStatusFlags.NoError)
                {
                    failure |= status;
                    continue;
                }

                data.Token.SigningKey = key;
                if (parameters.ValidateIssuerSigningKey && key is X509SecurityKey x509 && x509.Certificate is X509Certificate2 certificate)
                {
                    DateTime utcNow = parameters.TimeProvider.GetUtcNow().UtcDateTime;
                    if (certificate.NotBefore.ToUniversalTime() > DateTimeUtil.Add(utcNow, parameters.ClockSkew) ||
                        certificate.NotAfter.ToUniversalTime() < DateTimeUtil.Add(utcNow, parameters.ClockSkew.Negate()))
                        return TokenValidationStatusFlags.InvalidSigningKey;
                }

                return TokenValidationStatusFlags.NoError;
            }

            return failure == TokenValidationStatusFlags.NoError ? TokenValidationStatusFlags.SigningKeyNotFound : failure;
        }

        // These adapters are the only exception-translation boundaries. Rules above return statuses directly.
        private static TokenValidationStatusFlags ReadLocalToken(ReadOnlySpan<char> encodedToken, out LocalTokenData data)
        {
            data = default;
            try
            {
                data.Token = new JsonWebToken(encodedToken.ToString());
                data.Algorithm = data.Token.Alg;
                data.Kid = data.Token.Kid;
                data.X5t = data.Token.X5t;
                data.Type = data.Token.Typ;
                data.HasTokenType = data.Token.TryGetHeaderValue<object>(JwtHeaderParameterNames.Typ, out _);
                if (data.Token.IsEncrypted)
                {
                    _ = data.Token.Enc;
                    _ = data.Token.Zip;
                    return TokenValidationStatusFlags.NoError;
                }

                data.Signature = data.Token.IsSigned ? Base64UrlEncoder.DecodeBytes(data.Token.EncodedSignature) : Array.Empty<byte>();
                data.Issuer = data.Token.Issuer;
                data.HasIssuer = data.Token.HasPayloadClaim(JwtRegisteredClaimNames.Iss);
                data.Audiences = data.Token.Audiences.ToArray();
                data.HasAudience = data.Token.HasPayloadClaim(JwtRegisteredClaimNames.Aud);
                data.Actor = data.Token.Actor;
                data.NotBefore = data.Token.HasPayloadClaim(JwtRegisteredClaimNames.Nbf) ? data.Token.ValidFrom : (DateTime?)null;
                data.Expires = data.Token.HasPayloadClaim(JwtRegisteredClaimNames.Exp) ? data.Token.ValidTo : (DateTime?)null;
                return TokenValidationStatusFlags.NoError;
            }
            catch (Exception ex) when (ex is ArgumentException || ex is FormatException || ex is JsonException || ex is InvalidOperationException || ex is SecurityTokenException)
            {
                return TokenValidationStatusFlags.MalformedToken;
            }
        }

        private static TokenValidationStatusFlags VerifyLocalSignature(byte[] message, byte[] signature, string algorithm, SecurityKey key, TokenValidationParameters parameters)
        {
            CryptoProviderFactory factory = parameters.CryptoProviderFactory ?? key.CryptoProviderFactory;
            SignatureProvider provider = null;
            try
            {
                if (factory == null || !factory.IsSupportedAlgorithm(algorithm, key))
                    return TokenValidationStatusFlags.CryptographicFailure;

                provider = factory.CreateForVerifying(key, algorithm);
                if (provider == null)
                    return TokenValidationStatusFlags.CryptographicFailure;

                return provider.Verify(message, signature) ? TokenValidationStatusFlags.NoError : TokenValidationStatusFlags.InvalidSignature;
            }
            catch (Exception ex) when (ex is CryptographicException || ex is ArgumentException || ex is NotSupportedException)
            {
                return TokenValidationStatusFlags.CryptographicFailure;
            }
            finally
            {
                if (provider != null)
                    factory.ReleaseSignatureProvider(provider);
            }
        }

        private TokenValidationStatusFlags DecryptLocalToken(JsonWebToken token, TokenValidationParameters parameters, out string plaintext)
        {
            plaintext = null;
            try
            {
                if (string.IsNullOrEmpty(token.Enc))
                    return TokenValidationStatusFlags.DecryptionFailed;

                IEnumerable<SecurityKey> resolvedKeys = ResolveContentEncryptionKeys(token, parameters, null);
                SecurityKey[] keys = resolvedKeys?.Where(key => key != null).ToArray();
                if (keys == null || keys.Length == 0)
                    return TokenValidationStatusFlags.DecryptionKeyNotFound;

                IEnumerable<SecurityKey> contentKeys = UnwrapContentEncryptionKeys(token, parameters, keys);
                if (!contentKeys.Any())
                    return TokenValidationStatusFlags.CryptographicFailure;

                plaintext = JwtTokenUtilities.DecryptJwtToken(token, parameters, CreateJwtTokenDecryptionParameters(token, contentKeys));
                return TokenValidationStatusFlags.NoError;
            }
            catch (SecurityTokenDecompressionFailedException)
            {
                return TokenValidationStatusFlags.DecompressionFailed;
            }
            catch (Exception ex) when (ex is SecurityTokenException || ex is CryptographicException || ex is ArgumentException || ex is FormatException || ex is NotSupportedException)
            {
                return TokenValidationStatusFlags.DecryptionFailed;
            }
        }

        private static JsonWebTokenValidationResult LocalFailure(TokenValidationStatusFlags status, JsonWebToken token, TokenValidationParameters parameters) =>
            new JsonWebTokenValidationResult(status, parameters.IncludeTokenOnFailedValidation ? token : null);

        private struct LocalTokenData
        {
            internal JsonWebToken Token;
            internal string Algorithm;
            internal string Kid;
            internal string X5t;
            internal string Type;
            internal bool HasTokenType;
            internal string Issuer;
            internal bool HasIssuer;
            internal IEnumerable<string> Audiences;
            internal bool HasAudience;
            internal string Actor;
            internal DateTime? NotBefore;
            internal DateTime? Expires;
            internal byte[] Signature;
        }
    }
}
