// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>Machine-readable facts describing a token validation outcome.</summary>
    /// <remarks>Validation stops at the first rejection. Flags do not imply that every check ran.</remarks>
    [Flags]
    public enum TokenValidationStatusFlags
    {
        /// <summary>
        /// All required checks succeeded.
        /// </summary>
        NoError = 0,

        /// <summary>
        /// Validation has not completed.
        /// </summary>
        NotValidated = 1,

        /// <summary>
        /// The token is empty or malformed.
        /// </summary>
        MalformedToken = 2,

        /// <summary>
        /// The token exceeds the configured size limit.
        /// </summary>
        TokenTooLarge = 4,

        /// <summary>
        /// A required signature is absent.
        /// </summary>
        UnsignedToken = 8,

        /// <summary>
        /// An algorithm is not allowed by policy.
        /// </summary>
        AlgorithmNotAllowed = 16,

        /// <summary>
        /// No eligible signing key was available.
        /// </summary>
        SigningKeyNotFound = 32,

        /// <summary>
        /// Signature verification failed.
        /// </summary>
        InvalidSignature = 64,

        /// <summary>
        /// The signing key does not meet its validation requirements.
        /// </summary>
        InvalidSigningKey = 128,

        /// <summary>
        /// The issuer is not accepted.
        /// </summary>
        InvalidIssuer = 256,

        /// <summary>
        /// No accepted audience matched.
        /// </summary>
        InvalidAudience = 512,

        /// <summary>
        /// A required expiration time is missing.
        /// </summary>
        MissingExpiration = 1024,

        /// <summary>
        /// The token is expired.
        /// </summary>
        Expired = 2048,

        /// <summary>
        /// The token is not yet valid.
        /// </summary>
        NotYetValid = 4096,

        /// <summary>
        /// The validity interval is inconsistent.
        /// </summary>
        InvalidLifetime = 8192,

        /// <summary>
        /// The token type is not accepted.
        /// </summary>
        InvalidTokenType = 16384,

        /// <summary>
        /// Decryption or authentication of an encrypted token failed.
        /// </summary>
        DecryptionFailed = 32768,

        /// <summary>
        /// Decompression of an authenticated token failed.
        /// </summary>
        DecompressionFailed = 65536,

        /// <summary>
        /// An actor token failed validation; other flags describe the rejection.
        /// </summary>
        InvalidActor = 131072,

        /// <summary>
        /// The actor token nesting limit was exceeded.
        /// </summary>
        ActorNestingTooDeep = 262144,

        /// <summary>
        /// The cryptographic provider could not perform the requested operation.
        /// </summary>
        CryptographicFailure = 524288
    }
}
