// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Microsoft.IdentityModel.JsonWebTokens.Tests
{
    public class JsonWebTokenValidatorTests
    {
        public static TheoryData<string, bool, bool> ValidationCases
        {
            get
            {
                var cases = new TheoryData<string, bool, bool>();
                foreach (string scenario in new[] { "valid", "issuer", "missing-issuer", "empty-issuer", "audience", "missing-audience", "empty-audience", "expired", "not-yet-valid", "invalid-lifetime", "algorithm", "signature", "key", "type", "unsigned", "missing-expiration", "malformed", "empty" })
                    foreach (bool encrypted in new[] { false, true })
                        foreach (bool signatureLast in new[] { false, true })
                            cases.Add(scenario, encrypted, signatureLast);

                return cases;
            }
        }

        [Theory, MemberData(nameof(ValidationCases), DisableDiscoveryEnumeration = true)]
        public async Task ValidateToken_MatchesExistingHandler(string scenario, bool encrypted, bool signatureLast)
        {
            // Arrange
            var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
            var parameters = CreateParameters();
            parameters.ValidateSignatureLast = signatureLast;
            var descriptor = CreateDescriptor();
            if (encrypted)
            {
                descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
                parameters.TokenDecryptionKey = descriptor.EncryptingCredentials.Key;
                parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            }

            switch (scenario)
            {
                case "issuer": parameters.ValidIssuer = "other-issuer"; break;
                case "missing-issuer": descriptor.Issuer = null; break;
                case "empty-issuer": descriptor.Issuer = null; descriptor.Claims = new Dictionary<string, object> { [JwtRegisteredClaimNames.Iss] = "" }; break;
                case "audience": parameters.ValidAudience = "other-audience"; break;
                case "missing-audience": descriptor.Audience = null; break;
                case "empty-audience": descriptor.Audience = null; descriptor.Claims = new Dictionary<string, object> { [JwtRegisteredClaimNames.Aud] = Array.Empty<string>() }; break;
                case "expired": descriptor.NotBefore = DateTime.UtcNow.AddHours(-2); descriptor.Expires = DateTime.UtcNow.AddHours(-1); break;
                case "not-yet-valid": descriptor.NotBefore = DateTime.UtcNow.AddHours(1); descriptor.Expires = DateTime.UtcNow.AddHours(2); break;
                case "invalid-lifetime":
                    descriptor.NotBefore = null;
                    descriptor.Expires = null;
                    descriptor.Claims = new Dictionary<string, object>
                    {
                        [JwtRegisteredClaimNames.Nbf] = EpochTime.GetIntDate(DateTime.UtcNow.AddHours(1)),
                        [JwtRegisteredClaimNames.Exp] = EpochTime.GetIntDate(DateTime.UtcNow.AddHours(-1))
                    };
                    break;
                case "algorithm": parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha512, SecurityAlgorithms.Aes128CbcHmacSha256 }; break;
                case "signature": parameters.IssuerSigningKey = Default.SymmetricEncryptionKey256_2; break;
                case "key": parameters.IssuerSigningKey = null; parameters.TryAllIssuerSigningKeys = false; break;
                case "type": parameters.ValidTypes = new[] { "other-type" }; break;
                case "unsigned": descriptor.SigningCredentials = null; break;
                case "missing-expiration": descriptor.Expires = null; break;
            }

            string token = scenario == "empty" ? string.Empty : scenario == "malformed" ? "not-a-token" : handler.CreateToken(descriptor);
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult actual = validator.ValidateToken(token.AsMemory());
            TokenValidationResult expected = await handler.ValidateTokenAsync(token, parameters);

            // Assert
            Assert.True(actual.IsValid == (scenario == "valid"), actual.StatusFlags.ToString());
            Assert.Equal(expected.IsValid, actual.IsValid);
            Assert.Equal(ExpectedStatus(scenario), actual.StatusFlags);
            if (actual.IsValid)
            {
                Assert.Equal(expected.TokenType, actual.TokenType);
                Assert.Equal(expected.ClaimsIdentity.Claims.Select(c => (c.Type, c.Value, c.Issuer)), actual.ClaimsIdentity.Claims.Select(c => (c.Type, c.Value, c.Issuer)));
            }
        }

        [Fact]
        public void Constructor_SnapshotsSettingsAndCollections()
        {
            // Arrange
            var issuers = new List<string> { "issuer" };
            var audiences = new List<string> { "audience" };
            var algorithms = new List<string> { SecurityAlgorithms.HmacSha256 };
            var keys = new List<SecurityKey> { Default.SymmetricSigningKey };
            var parameters = new TokenValidationParameters
            {
                ValidIssuers = issuers,
                ValidAudiences = audiences,
                ValidAlgorithms = algorithms,
                IssuerSigningKeys = keys
            };
            var validator = new JsonWebTokenValidator(parameters);
            string token = new JsonWebTokenHandler().CreateToken(CreateDescriptor());

            // Act
            issuers.Clear();
            audiences.Clear();
            algorithms.Clear();
            keys.Clear();
            parameters.ValidTypes = new[] { "other-type" };
            parameters.IssuerValidator = (_, _, _) => throw new InvalidOperationException("Must not execute.");
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.True(result.IsValid, result.StatusFlags.ToString());
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Constructor_RejectsConfigurationManagerWithoutCallingIt(bool onActor)
        {
            // Arrange
            var manager = new TrackingConfigurationManager();
            var parameters = CreateParameters();
            if (onActor)
            {
                parameters.ValidateActor = true;
                parameters.ActorValidationParameters = CreateParameters();
                parameters.ActorValidationParameters.ConfigurationManager = manager;
            }
            else
            {
                parameters.ConfigurationManager = manager;
            }

            // Act
            var exception = Assert.Throws<NotSupportedException>(() => new JsonWebTokenValidator(parameters));

            // Assert
            Assert.Contains(nameof(parameters.ConfigurationManager), exception.Message);
            Assert.Equal(0, manager.Calls);
        }

        [Theory]
        [InlineData("issuer")]
        [InlineData("async-issuer")]
        [InlineData("key-resolver")]
        [InlineData("decryption-resolver")]
        [InlineData("replay")]
        [InlineData("refresh")]
        [InlineData("lkg")]
        public void Constructor_RejectsUnsupportedBehavior(string behavior)
        {
            // Arrange
            var parameters = CreateParameters();
            bool called = false;
            switch (behavior)
            {
                case "issuer": parameters.IssuerValidator = (issuer, _, _) => { called = true; return issuer; }; break;
                case "async-issuer": parameters.IssuerValidatorAsync = (issuer, _, _) => { called = true; return new ValueTask<string>(issuer); }; break;
                case "key-resolver": parameters.IssuerSigningKeyResolver = (_, _, _, _) => { called = true; return Array.Empty<SecurityKey>(); }; break;
                case "decryption-resolver": parameters.TokenDecryptionKeyResolver = (_, _, _, _) => { called = true; return Array.Empty<SecurityKey>(); }; break;
                case "replay": parameters.ValidateTokenReplay = true; break;
                case "refresh": parameters.RefreshBeforeValidation = true; break;
                case "lkg": parameters.ValidateWithLKG = true; break;
            }

            // Act
            Assert.Throws<NotSupportedException>(() => new JsonWebTokenValidator(parameters));

            // Assert
            Assert.False(called);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public void ValidateToken_ValidatesActorAgainstCapturedLocalSettings(bool invalidActor, bool encryptedActor)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var actorDescriptor = CreateDescriptor();
            actorDescriptor.Issuer = invalidActor ? "untrusted-actor" : "actor-issuer";
            if (encryptedActor)
                actorDescriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;

            var outerDescriptor = CreateDescriptor();
            outerDescriptor.Claims = new Dictionary<string, object> { [JwtRegisteredClaimNames.Actort] = handler.CreateToken(actorDescriptor) };
            var parameters = CreateParameters();
            parameters.ValidateActor = true;
            parameters.ActorValidationParameters = CreateParameters();
            parameters.ActorValidationParameters.ValidIssuer = "actor-issuer";
            if (encryptedActor)
            {
                parameters.ActorValidationParameters.TokenDecryptionKey = actorDescriptor.EncryptingCredentials.Key;
                parameters.ActorValidationParameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, actorDescriptor.EncryptingCredentials.Enc };
            }

            var validator = new JsonWebTokenValidator(parameters);
            parameters.ActorValidationParameters.ValidIssuer = "changed-after-construction";
            string token = handler.CreateToken(outerDescriptor);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.Equal(!invalidActor, result.IsValid);
            if (invalidActor)
                Assert.Equal(TokenValidationStatusFlags.InvalidActor | TokenValidationStatusFlags.InvalidIssuer, result.StatusFlags);
        }

        [Fact]
        public void Constructor_RejectsCyclicActorSettings()
        {
            // Arrange
            var parameters = CreateParameters();
            parameters.ActorValidationParameters = parameters;

            // Act / Assert
            Assert.Throws<ArgumentException>(() => new JsonWebTokenValidator(parameters));
        }

        [Fact]
        public void ValidateToken_KeyRolloverRequiresExplicitReplacementWithoutRefreshing()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var parameters = CreateParameters();
            var previousValidator = new JsonWebTokenValidator(parameters);
            var replacementKey = Default.SymmetricEncryptionKey256_2;
            var descriptor = CreateDescriptor();
            descriptor.SigningCredentials = new SigningCredentials(replacementKey, SecurityAlgorithms.HmacSha256);
            string token = handler.CreateToken(descriptor);
            var manager = new TrackingConfigurationManager();
            parameters.ConfigurationManager = manager;

            // Act
            JsonWebTokenValidationResult previousResult = previousValidator.ValidateToken(token.AsSpan());
            parameters.ConfigurationManager = null;
            parameters.IssuerSigningKey = replacementKey;
            var replacementValidator = new JsonWebTokenValidator(parameters);
            JsonWebTokenValidationResult replacementResult = replacementValidator.ValidateToken(token.AsSpan());

            // Assert
            Assert.False(previousResult.IsValid);
            Assert.True(replacementResult.IsValid, replacementResult.StatusFlags.ToString());
            Assert.Equal(0, manager.Calls);
        }

        [Fact]
        public void ValidateToken_RejectsOversizedInputBeforeParsing()
        {
            // Arrange
            var validator = new JsonWebTokenValidator(CreateParameters(), maximumTokenSizeInBytes: 10);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken("not-even-a-jwt".AsSpan());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.TokenTooLarge, result.StatusFlags);
        }

        [Fact]
        public async Task ValidateToken_AllowsConcurrentCalls()
        {
            // Arrange
            var validator = new JsonWebTokenValidator(CreateParameters());
            string token = new JsonWebTokenHandler().CreateToken(CreateDescriptor());

            // Act
            JsonWebTokenValidationResult[] results = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() => validator.ValidateToken(token.AsSpan()))));

            // Assert
            Assert.All(results, result => Assert.True(result.IsValid, result.StatusFlags.ToString()));
            Assert.NotSame(results[0].SecurityToken, results[1].SecurityToken);
        }

        private static TokenValidationParameters CreateParameters() => new TokenValidationParameters
        {
            ValidIssuer = "issuer",
            ValidAudience = "audience",
            ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
            ValidTypes = new[] { "at+jwt" },
            IssuerSigningKey = Default.SymmetricSigningKey,
            ClockSkew = TimeSpan.Zero
        };

        private static TokenValidationStatusFlags ExpectedStatus(string scenario) => scenario switch
        {
            "valid" => TokenValidationStatusFlags.NoError,
            "issuer" => TokenValidationStatusFlags.InvalidIssuer,
            "missing-issuer" => TokenValidationStatusFlags.MissingRequiredClaim,
            "empty-issuer" => TokenValidationStatusFlags.InvalidIssuer,
            "audience" => TokenValidationStatusFlags.InvalidAudience,
            "missing-audience" => TokenValidationStatusFlags.MissingRequiredClaim,
            "empty-audience" => TokenValidationStatusFlags.InvalidAudience,
            "expired" => TokenValidationStatusFlags.Expired,
            "not-yet-valid" => TokenValidationStatusFlags.NotYetValid,
            "invalid-lifetime" => TokenValidationStatusFlags.InvalidLifetime,
            "algorithm" => TokenValidationStatusFlags.AlgorithmNotAllowed,
            "signature" => TokenValidationStatusFlags.InvalidSignature,
            "key" => TokenValidationStatusFlags.SigningKeyNotFound,
            "type" => TokenValidationStatusFlags.InvalidTokenType,
            "unsigned" => TokenValidationStatusFlags.UnsignedToken,
            "missing-expiration" => TokenValidationStatusFlags.MissingExpiration,
            _ => TokenValidationStatusFlags.MalformedToken
        };

        [Fact]
        public void ValidateToken_RuleRejectionsDoNotThrowInternally()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(CreateDescriptor());
            var validators = new List<JsonWebTokenValidator>();
            foreach (string scenario in new[] { "issuer", "audience", "expired", "algorithm", "signature", "key", "type" })
            {
                var parameters = CreateParameters();
                switch (scenario)
                {
                    case "issuer": parameters.ValidIssuer = "other"; break;
                    case "audience": parameters.ValidAudience = "other"; break;
                    case "expired": parameters.TimeProvider = new FutureTimeProvider(); break;
                    case "algorithm": parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha512 }; break;
                    case "signature": parameters.IssuerSigningKey = Default.SymmetricEncryptionKey256_2; break;
                    case "key": parameters.IssuerSigningKey = null; break;
                    case "type": parameters.ValidTypes = new[] { "other" }; break;
                }

                validators.Add(new JsonWebTokenValidator(parameters));
            }

            new JsonWebTokenValidator(CreateParameters()).ValidateToken(token.AsSpan());
            var exceptions = new List<Exception>();
            var results = new List<JsonWebTokenValidationResult>();
            int thread = Thread.CurrentThread.ManagedThreadId;
            void OnException(object sender, FirstChanceExceptionEventArgs args)
            {
                if (Thread.CurrentThread.ManagedThreadId == thread)
                    exceptions.Add(args.Exception);
            }

            // Act
            AppDomain.CurrentDomain.FirstChanceException += OnException;
            try
            {
                foreach (JsonWebTokenValidator validator in validators)
                    results.Add(validator.ValidateToken(token.AsSpan()));
            }
            finally
            {
                AppDomain.CurrentDomain.FirstChanceException -= OnException;
            }

            // Assert
            Assert.All(results, result => Assert.False(result.IsValid));
            Assert.Empty(exceptions);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public void ValidateToken_FailureDataRemainsSeparateFromIdentity(bool includeToken, bool encrypted)
        {
            // Arrange
            var parameters = CreateParameters();
            parameters.ValidAudience = "other";
            parameters.IncludeTokenOnFailedValidation = includeToken;
            var descriptor = CreateDescriptor();
            if (encrypted)
            {
                descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
                parameters.TokenDecryptionKey = descriptor.EncryptingCredentials.Key;
                parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            }

            string token = new JsonWebTokenHandler().CreateToken(descriptor);
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.Equal(TokenValidationStatusFlags.InvalidAudience, result.StatusFlags);
            Assert.False(result.IsValid);
            Assert.Null(result.SecurityToken);
            Assert.Null(result.ClaimsIdentity);
            Assert.Null(result.Claims);
            Assert.Equal(includeToken, result.TokenOnFailedValidation != null);
            if (includeToken)
            {
                JsonWebToken parsed = encrypted ? result.TokenOnFailedValidation.InnerToken : result.TokenOnFailedValidation;
                Assert.Equal("issuer", parsed.Issuer);
                Assert.Equal(token, result.TokenOnFailedValidation.EncodedToken);
            }
        }

        [Fact]
        public void DefaultResult_IsInvalidWithoutFailures()
        {
            JsonWebTokenValidationResult result = default;
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.NoError, result.StatusFlags);
            Assert.Null(result.SecurityToken);
        }

        [Theory]
        [InlineData(TokenValidationStatusFlags.NoError, true)]
        [InlineData(TokenValidationStatusFlags.Expired, false)]
        [InlineData(TokenValidationStatusFlags.InvalidActor | TokenValidationStatusFlags.InvalidIssuer, false)]
        public void ConstructedResult_TracksValiditySeparatelyFromDefault(TokenValidationStatusFlags statusFlags, bool isValid)
        {
            // Act
            var result = new JsonWebTokenValidationResult(statusFlags);

            // Assert
            Assert.Equal(isValid, result.IsValid);
            Assert.Equal(statusFlags, result.StatusFlags);
        }

        [Theory]
        [InlineData("{", "{}", "AA")]
        [InlineData("[]", "{}", "AA")]
        [InlineData("{\"alg\":\"HS256\"}", "{\"exp\":\"invalid\"}", "AA")]
        [InlineData("{\"alg\":\"HS256\"}", "{}", "?")]
        public void ValidateToken_MalformedInputReturnsStatus(string header, string payload, string signature)
        {
            // Arrange
            string token = Base64UrlEncoder.Encode(header) + "." + Base64UrlEncoder.Encode(payload) + "." + signature;
            var validator = new JsonWebTokenValidator(CreateParameters());

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.MalformedToken, result.StatusFlags);
            Assert.Null(result.SecurityToken);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public void ValidateToken_RejectsTamperedJweWithoutThrowing(bool compressed, bool alterCiphertext)
        {
            // Arrange
            var descriptor = CreateDescriptor();
            descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
            if (compressed)
                descriptor.CompressionAlgorithm = CompressionAlgorithms.Deflate;

            string[] parts = new JsonWebTokenHandler().CreateToken(descriptor).Split('.');
            int index = alterCiphertext ? 3 : 4;
            char[] altered = parts[index].ToCharArray();
            altered[0] = altered[0] == 'A' ? 'B' : 'A';
            parts[index] = new string(altered);
            string token = string.Join(".", parts);
            var parameters = CreateParameters();
            parameters.TokenDecryptionKey = descriptor.EncryptingCredentials.Key;
            parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.DecryptionFailed, result.StatusFlags);
            Assert.Null(result.ClaimsIdentity);
        }

        [Fact]
        public void ValidateToken_ExpectedCryptographicFailureReturnsStatus()
        {
            // Arrange
            var parameters = CreateParameters();
            parameters.CryptoProviderFactory = new ThrowingCryptoProviderFactory(new CryptographicException("Provider could not verify."));
            var validator = new JsonWebTokenValidator(parameters);
            string token = new JsonWebTokenHandler().CreateToken(CreateDescriptor());

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.CryptographicFailure, result.StatusFlags);
        }

        [Fact]
        public void ValidateToken_DoesNotHideUnexpectedProviderFaults()
        {
            // Arrange
            var fault = new InvalidOperationException("Unexpected provider bug.");
            var parameters = CreateParameters();
            parameters.CryptoProviderFactory = new ThrowingCryptoProviderFactory(fault);
            var validator = new JsonWebTokenValidator(parameters);
            string token = new JsonWebTokenHandler().CreateToken(CreateDescriptor());

            // Act / Assert
            Assert.Same(fault, Assert.Throws<InvalidOperationException>(() => validator.ValidateToken(token.AsSpan())));
        }

        [Theory]
        [InlineData(SecurityAlgorithms.RsaSha256, false)]
        [InlineData(SecurityAlgorithms.RsaSha256, true)]
        [InlineData(SecurityAlgorithms.RsaSsaPssSha256, false)]
        [InlineData(SecurityAlgorithms.RsaSsaPssSha256, true)]
        [InlineData(SecurityAlgorithms.EcdsaSha256, false)]
        [InlineData(SecurityAlgorithms.EcdsaSha256, true)]
        public void ValidateToken_AsymmetricSignaturesReturnStatus(string algorithm, bool tampered)
        {
            // Arrange
            bool ecdsa = algorithm == SecurityAlgorithms.EcdsaSha256;
            SecurityKey signingKey = ecdsa ? KeyingMaterial.Ecdsa256Key : KeyingMaterial.RsaSecurityKey_2048;
            SecurityKey publicKey = ecdsa ? KeyingMaterial.Ecdsa256Key_Public : KeyingMaterial.RsaSecurityKey_2048_Public;
            var descriptor = CreateDescriptor();
            descriptor.SigningCredentials = new SigningCredentials(signingKey, algorithm);
            string token = new JsonWebTokenHandler().CreateToken(descriptor);
            if (tampered)
            {
                char[] altered = token.ToCharArray();
                int start = token.LastIndexOf('.') + 1;
                altered[start] = altered[start] == 'A' ? 'B' : 'A';
                token = new string(altered);
            }

            var parameters = CreateParameters();
            parameters.IssuerSigningKey = publicKey;
            parameters.ValidAlgorithms = new[] { algorithm };
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.Equal(!tampered, result.IsValid);
            Assert.Equal(tampered ? TokenValidationStatusFlags.InvalidSignature : TokenValidationStatusFlags.NoError, result.StatusFlags);
        }

        [Theory]
        [InlineData("issuer-disabled")]
        [InlineData("audience-disabled")]
        [InlineData("audience-optional")]
        [InlineData("token-type-unrestricted")]
        public async Task ValidateToken_MissingArtifactsRespectExistingPolicy(string scenario)
        {
            // Arrange
            var descriptor = CreateDescriptor();
            var parameters = CreateParameters();
            switch (scenario)
            {
                case "issuer-disabled": descriptor.Issuer = null; parameters.ValidateIssuer = false; break;
                case "audience-disabled": descriptor.Audience = null; parameters.ValidateAudience = false; break;
                case "audience-optional": descriptor.Audience = null; parameters.RequireAudience = false; break;
                case "token-type-unrestricted": descriptor.TokenType = "other"; parameters.ValidTypes = null; break;
            }

            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(descriptor);
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());
            TokenValidationResult expected = await handler.ValidateTokenAsync(token, parameters);

            // Assert
            Assert.True(expected.IsValid);
            Assert.True(result.IsValid, result.StatusFlags.ToString());
            Assert.Equal(TokenValidationStatusFlags.NoError, result.StatusFlags);
        }

        [Theory]
        [InlineData("{\"alg\":\"none\"}", TokenValidationStatusFlags.MissingTokenType)]
        [InlineData("{\"alg\":\"none\",\"typ\":null}", TokenValidationStatusFlags.InvalidTokenType)]
        [InlineData("{\"alg\":\"none\",\"typ\":\"\"}", TokenValidationStatusFlags.InvalidTokenType)]
        [InlineData("{\"alg\":\"none\",\"typ\":\"JWT\"}", TokenValidationStatusFlags.InvalidTokenType)]
        public async Task ValidateToken_DistinguishesMissingFromRejectedTokenType(string header, TokenValidationStatusFlags status)
        {
            // Arrange
            var parameters = CreateParameters();
            parameters.RequireSignedTokens = false;
            parameters.RequireExpirationTime = false;
            string token = Base64UrlEncoder.Encode(header) + "." + Base64UrlEncoder.Encode("{\"iss\":\"issuer\",\"aud\":\"audience\"}") + ".";
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());
            TokenValidationResult expected = await new JsonWebTokenHandler().ValidateTokenAsync(token, parameters);

            // Assert
            Assert.False(expected.IsValid);
            Assert.False(result.IsValid);
            Assert.Equal(status, result.StatusFlags);
        }

        [Theory]
        [InlineData("missing", false)]
        [InlineData("missing", true)]
        [InlineData("unknown-kid", false)]
        [InlineData("unknown-kid", true)]
        [InlineData("fallback", false)]
        [InlineData("fallback", true)]
        [InlineData("wrong-key", false)]
        [InlineData("wrong-key", true)]
        public async Task ValidateToken_DistinguishesMissingDecryptionKeyFromAuthenticationFailure(string scenario, bool wrapped)
        {
            // Arrange
            var encryptionKey = new SymmetricSecurityKey(Default.SymmetricEncryptionKey256.Key) { KeyId = "encryption-key" };
            var descriptor = CreateDescriptor();
            descriptor.EncryptingCredentials = new EncryptingCredentials(encryptionKey, wrapped ? SecurityAlgorithms.Aes256KW : JwtConstants.DirectKeyUseAlg, SecurityAlgorithms.Aes128CbcHmacSha256);
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(descriptor);

            var parameters = CreateParameters();
            parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            parameters.TryAllDecryptionKeys = scenario == "fallback";
            if (scenario != "missing")
            {
                byte[] key = scenario == "wrong-key" ? Default.SymmetricEncryptionKey256_2.Key : encryptionKey.Key;
                parameters.TokenDecryptionKey = new SymmetricSecurityKey(key) { KeyId = scenario == "wrong-key" ? encryptionKey.KeyId : "other-key" };
            }

            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());
            TokenValidationResult expected = await handler.ValidateTokenAsync(token, parameters);

            // Assert
            Assert.Equal(scenario == "fallback", expected.IsValid);
            Assert.Equal(expected.IsValid, result.IsValid);
            TokenValidationStatusFlags status = scenario == "fallback" ? TokenValidationStatusFlags.NoError
                : scenario == "wrong-key" ? TokenValidationStatusFlags.DecryptionFailed : TokenValidationStatusFlags.DecryptionKeyNotFound;
            Assert.Equal(status, result.StatusFlags);
            Assert.Equal(status == TokenValidationStatusFlags.DecryptionKeyNotFound, (result.StatusFlags & TokenValidationStatusFlags.KeyErrors) != TokenValidationStatusFlags.NoError);
            Assert.Equal(status == TokenValidationStatusFlags.DecryptionFailed, (result.StatusFlags & TokenValidationStatusFlags.CryptographicErrors) != TokenValidationStatusFlags.NoError);
        }

        [Fact]
        public void ValidateToken_UnsupportedUnwrappingKeyIsNotReportedAsMissing()
        {
            // Arrange
            var descriptor = CreateDescriptor();
            descriptor.EncryptingCredentials = new EncryptingCredentials(Default.SymmetricEncryptionKey256, SecurityAlgorithms.Aes256KW, SecurityAlgorithms.Aes128CbcHmacSha256);
            string token = new JsonWebTokenHandler().CreateToken(descriptor);
            var key = KeyingMaterial.RsaSecurityKey1;
            key.KeyId = descriptor.EncryptingCredentials.Key.KeyId;
            var parameters = CreateParameters();
            parameters.TokenDecryptionKey = key;
            parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.CryptographicFailure, result.StatusFlags);
        }

        [Fact]
        public void ValidateToken_ActorLifetimeFailureCanBeClassifiedWithoutLosingContext()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var descriptor = CreateDescriptor();
            descriptor.Claims = new Dictionary<string, object> { [JwtRegisteredClaimNames.Actort] = handler.CreateToken(CreateDescriptor()) };
            string token = handler.CreateToken(descriptor);
            var parameters = CreateParameters();
            parameters.ValidateActor = true;
            parameters.ActorValidationParameters = CreateParameters();
            parameters.ActorValidationParameters.TimeProvider = new FutureTimeProvider();
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsSpan());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.InvalidActor | TokenValidationStatusFlags.Expired, result.StatusFlags);
            Assert.Equal(TokenValidationStatusFlags.Expired, result.StatusFlags & TokenValidationStatusFlags.LifetimeErrors);
        }

        [Theory]
        [InlineData(false, false, false)]
        [InlineData(true, false, false)]
        [InlineData(false, true, false)]
        [InlineData(true, true, false)]
        [InlineData(false, true, true)]
        [InlineData(true, true, true)]
        public void ValidateToken_PreservesSlicedInputMemoryWithoutEncodedStrings(bool arrayBacked, bool encrypted, bool compressed)
        {
            // Arrange
            var descriptor = CreateDescriptor();
            var parameters = CreateParameters();
            if (encrypted)
            {
                descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
                descriptor.CompressionAlgorithm = compressed ? CompressionAlgorithms.Deflate : null;
                parameters.TokenDecryptionKey = descriptor.EncryptingCredentials.Key;
                parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            }

            string token = new JsonWebTokenHandler().CreateToken(descriptor);
            string framed = "prefix" + token + "suffix";
            ReadOnlyMemory<char> input = arrayBacked ? framed.ToCharArray().AsMemory(6, token.Length) : framed.AsMemory(6, token.Length);
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(input);

            // Assert
            Assert.True(result.IsValid, result.StatusFlags.ToString());
            Assert.Equal(input, result.SecurityToken.EncodedTokenMemory);
            AssertNoEncodedTokenStrings(result.SecurityToken);
            if (encrypted)
            {
                Assert.True(MemoryMarshal.TryGetArray(result.SecurityToken.InnerToken.EncodedTokenMemory, out _));
                AssertNoEncodedTokenStrings(result.SecurityToken.InnerToken);
            }
        }

        [Fact]
        public void ValidateToken_StringOverloadKeepsOriginalStringBacking()
        {
            // Arrange
            string token = new JsonWebTokenHandler().CreateToken(CreateDescriptor());
            var validator = new JsonWebTokenValidator(CreateParameters());

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token);

            // Assert
            Assert.True(result.IsValid);
            Assert.True(MemoryMarshal.TryGetString(result.SecurityToken.EncodedTokenMemory, out string backing, out int start, out int length));
            Assert.Same(token, backing);
            Assert.Equal(0, start);
            Assert.Equal(token.Length, length);
            AssertNoEncodedTokenStrings(result.SecurityToken);
        }

        [Fact]
        public void ValidateToken_SpanOverloadOwnsItsReturnedTokenMemory()
        {
            // Arrange
            string token = new JsonWebTokenHandler().CreateToken(CreateDescriptor());
            char[] buffer = token.ToCharArray();
            var validator = new JsonWebTokenValidator(CreateParameters());

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(buffer.AsSpan());
            buffer[0] = '?';

            // Assert
            Assert.True(result.IsValid);
            Assert.True(result.SecurityToken.EncodedTokenMemory.Span.SequenceEqual(token.AsSpan()));
            Assert.True(MemoryMarshal.TryGetArray(result.SecurityToken.EncodedTokenMemory, out ArraySegment<char> owned));
            Assert.NotSame(buffer, owned.Array);
            AssertNoEncodedTokenStrings(result.SecurityToken);
        }

        [Theory]
        [InlineData("empty-allow-lists")]
        [InlineData("audience-list")]
        [InlineData("audience-single-fallback")]
        [InlineData("audience-list-first")]
        public async Task ValidateToken_ExplicitCollectionsPreserveExistingPolicy(string scenario)
        {
            // Arrange
            var parameters = CreateParameters();
            switch (scenario)
            {
                case "empty-allow-lists": parameters.ValidAlgorithms = Array.Empty<string>(); parameters.ValidTypes = Array.Empty<string>(); break;
                case "audience-list": parameters.ValidAudience = null; parameters.ValidAudiences = new[] { "other", "audience" }; break;
                case "audience-single-fallback": parameters.ValidAudiences = new[] { "other" }; break;
                case "audience-list-first": parameters.ValidAudience = "other"; parameters.ValidAudiences = new[] { "audience" }; break;
            }

            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(CreateDescriptor());
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsMemory());
            TokenValidationResult expected = await handler.ValidateTokenAsync(token, parameters);

            // Assert
            Assert.True(expected.IsValid);
            Assert.True(result.IsValid, result.StatusFlags.ToString());
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ValidateToken_ExplicitKeyCollectionsPreserveFallback(bool encrypted)
        {
            // Arrange
            var descriptor = CreateDescriptor();
            var parameters = CreateParameters();
            parameters.IssuerSigningKey = null;
            parameters.IssuerSigningKeys = new SecurityKey[] { null, Default.SymmetricEncryptionKey256_2, Default.SymmetricSigningKey };
            var signingKey = new SymmetricSecurityKey(((SymmetricSecurityKey)descriptor.SigningCredentials.Key).Key) { KeyId = "unmatched-signing-key" };
            descriptor.SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256);
            if (encrypted)
            {
                var encryptionKey = new SymmetricSecurityKey(Default.SymmetricEncryptionKey256.Key) { KeyId = "unmatched-decryption-key" };
                descriptor.EncryptingCredentials = new EncryptingCredentials(encryptionKey, JwtConstants.DirectKeyUseAlg, SecurityAlgorithms.Aes128CbcHmacSha256);
                parameters.TokenDecryptionKeys = new SecurityKey[] { null, Default.SymmetricEncryptionKey256_2, Default.SymmetricEncryptionKey256 };
                parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, descriptor.EncryptingCredentials.Enc };
            }

            string token = new JsonWebTokenHandler().CreateToken(descriptor);
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsMemory());

            // Assert
            Assert.True(result.IsValid, result.StatusFlags.ToString());
            AssertNoEncodedTokenStrings(result.SecurityToken);
        }

        [Fact]
        public void ValidateToken_InvalidAuthenticatedDeflateReturnsDecompressionFailure()
        {
            // Arrange
            var key = Default.SymmetricEncryptionKey256;
            string header = Base64UrlEncoder.Encode("{\"alg\":\"dir\",\"enc\":\"A128CBC-HS256\",\"zip\":\"DEF\"}");
            string token;
            using (AuthenticatedEncryptionProvider provider = key.CryptoProviderFactory.CreateAuthenticatedEncryptionProvider(key, SecurityAlgorithms.Aes128CbcHmacSha256))
            {
                var encrypted = provider.Encrypt(new byte[] { 0x07 }, Encoding.ASCII.GetBytes(header));
                token = string.Join(".", header, string.Empty, Base64UrlEncoder.Encode(encrypted.IV), Base64UrlEncoder.Encode(encrypted.Ciphertext), Base64UrlEncoder.Encode(encrypted.AuthenticationTag));
            }

            var parameters = CreateParameters();
            parameters.TokenDecryptionKey = key;
            parameters.ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256, SecurityAlgorithms.Aes128CbcHmacSha256 };
            var validator = new JsonWebTokenValidator(parameters);

            // Act
            JsonWebTokenValidationResult result = validator.ValidateToken(token.AsMemory());

            // Assert
            Assert.False(result.IsValid);
            Assert.Equal(TokenValidationStatusFlags.DecompressionFailed, result.StatusFlags);
        }

        private static void AssertNoEncodedTokenStrings(JsonWebToken token)
        {
            foreach (string field in new[] { "_encodedToken", "_encodedHeader", "_encodedPayload", "_encodedSignature" })
                Assert.Null(typeof(JsonWebToken).GetField(field, BindingFlags.Instance | BindingFlags.NonPublic).GetValue(token));
        }

        private sealed class ThrowingCryptoProviderFactory : CryptoProviderFactory
        {
            private readonly Exception _fault;

            public ThrowingCryptoProviderFactory(Exception fault)
            {
                _fault = fault;
            }

            public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm) => throw _fault;
        }

        private sealed class FutureTimeProvider : TimeProvider
        {
            public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow.AddDays(1);
        }

        private static SecurityTokenDescriptor CreateDescriptor() => new SecurityTokenDescriptor
        {
            Issuer = "issuer",
            Audience = "audience",
            TokenType = "at+jwt",
            NotBefore = DateTime.UtcNow.AddMinutes(-1),
            Expires = DateTime.UtcNow.AddMinutes(10),
            SigningCredentials = new SigningCredentials(Default.SymmetricSigningKey, SecurityAlgorithms.HmacSha256)
        };

        private sealed class TrackingConfigurationManager : BaseConfigurationManager
        {
            internal int Calls { get; private set; }

            public override Task<BaseConfiguration> GetBaseConfigurationAsync(CancellationToken cancel)
            {
                Calls++;
                throw new InvalidOperationException("Metadata retrieval must not execute.");
            }

            public override void RequestRefresh()
            {
                Calls++;
                throw new InvalidOperationException("Metadata refresh must not execute.");
            }
        }
    }
}
