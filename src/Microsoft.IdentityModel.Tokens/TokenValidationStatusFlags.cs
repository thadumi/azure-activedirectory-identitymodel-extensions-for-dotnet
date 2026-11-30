// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Diagnostics.CodeAnalysis;

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>
    /// Failure reasons from token validation.
    /// Each flag represents a distinct failure reason, and multiple flags can be combined to indicate compound failures.
    /// Category masks classify failures; they do not prescribe retries, token refresh, or key acquisition.
    ///
    /// Always check the result's IsValid property: NoError alone does not establish that validation ran.
    /// 
    /// Based ont the implementation, the validation can stop at the first rejection;
    /// therefore flags do not imply that every check ran.
    /// 
    /// InvalidActor adds context to the underlying rejection, for example InvalidActor | Expired.
    /// 
    /// Names use Missing* or *NotFound when an expected artifact is absent,
    /// and Invalid* when a present artifact is rejected. 
    /// MalformedToken describes input that cannot be parsed for validation.
    /// </summary>
    ///
    [CLSCompliant(false)]
    [Flags]
    [SuppressMessage("Design", "CA1028:Enum Storage should be Int32", Justification = "The failure bitmask intentionally reserves 64 unsigned bits for validation flags.")]
    public enum TokenValidationStatusFlags : ulong
    {
        /// <summary>
        /// No validation failures have been recorded.
        /// This does not indicate whether validation has run successfully.
        /// For it you need to use "IsValid" on the validation result.
        /// </summary>
        NoError = 0,

        /// <summary>
        /// The token is empty or malformed.
        /// </summary>
        MalformedToken = 1UL << 1,

        /// <summary>
        /// The token exceeds the configured size limit.
        /// </summary>
        TokenTooLarge = 1UL << 2,

        /// <summary>
        /// A required signature is absent.
        /// </summary>
        UnsignedToken = 1UL << 3,

        /// <summary>
        /// An algorithm is not allowed by policy.
        /// </summary>
        AlgorithmNotAllowed = 1UL << 4,

        /// <summary>
        /// No eligible signing key was available.
        /// </summary>
        SigningKeyNotFound = 1UL << 5,

        /// <summary>
        /// Signature verification completed and reported a mismatch, rather than a provider failure.
        /// </summary>
        InvalidSignature = 1UL << 6,

        /// <summary>
        /// The signing key does not meet its validation requirements.
        /// </summary>
        InvalidSigningKey = 1UL << 7,

        /// <summary>
        /// An issuer claim is present but is not accepted.
        /// </summary>
        InvalidIssuer = 1UL << 8,

        /// <summary>
        /// An audience claim is present but contains no accepted audience.
        /// </summary>
        InvalidAudience = 1UL << 9,

        /// <summary>
        /// A required expiration time is missing.
        /// </summary>
        MissingExpiration = 1UL << 10,

        /// <summary>
        /// The token is expired.
        /// </summary>
        Expired = 1UL << 11,

        /// <summary>
        /// The token is not yet valid.
        /// </summary>
        NotYetValid = 1UL << 12,

        /// <summary>
        /// The validity interval is inconsistent: nbf is later than exp. This does not validate iat.
        /// </summary>
        InvalidLifetime = 1UL << 13,

        /// <summary>
        /// The typ header is present but does not match an allowed token type, such as at+jwt.
        /// </summary>
        InvalidTokenType = 1UL << 14,

        /// <summary>
        /// Available keys could not decrypt or authenticate the JWE, including an authentication-tag mismatch.
        /// Existing JWE backends may also mask key-unwrapping or provider failures behind this status.
        /// </summary>
        DecryptionFailed = 1UL << 15,

        /// <summary>
        /// Decompression of an authenticated token failed.
        /// </summary>
        DecompressionFailed = 1UL << 16,

        /// <summary>
        /// An actor token failed validation. Combined with its underlying rejection flags, for example InvalidActor | Expired.
        /// </summary>
        InvalidActor = 1UL << 17,

        /// <summary>
        /// The actor token nesting limit was exceeded.
        /// </summary>
        ActorNestingTooDeep = 1UL << 18,

        /// <summary>
        /// The algorithm/key combination is unsupported, or a cryptographic provider failed without a definitive signature verdict.
        /// This is distinct from policy rejection (AlgorithmNotAllowed) and a verified mismatch (InvalidSignature).
        /// </summary>
        CryptographicFailure = 1UL << 19,

        /// <summary>
        /// No host-supplied decryption key was selected under the key-identifier and TryAllDecryptionKeys rules.
        /// This is not an authentication-tag mismatch.
        /// </summary>
        DecryptionKeyNotFound = 1UL << 20,

        /// <summary>
        /// A claim required by an enabled check is absent. The local core reports this for iss or aud;
        /// a missing required exp is reported as MissingExpiration. This does not require sub, jti, or custom claims.
        /// </summary>
        MissingRequiredClaim = 1UL << 21,

        /// <summary>
        /// The typ header is absent when allowed token types are configured.
        /// </summary>
        MissingTokenType = 1UL << 22,

        /// <summary>
        /// Any time-based validity failure. Does not include an iat check.
        /// </summary>
        LifetimeErrors = MissingExpiration | Expired | NotYetValid | InvalidLifetime,

        /// <summary>
        /// Any supported key lookup or key validation failure.
        /// </summary>
        KeyErrors = SigningKeyNotFound | InvalidSigningKey | DecryptionKeyNotFound,

        /// <summary>
        /// Any signature, decryption, or cryptographic provider failure. Algorithm policy and decompression failures are separate.
        /// </summary>
        CryptographicErrors = UnsignedToken | InvalidSignature | DecryptionFailed | CryptographicFailure
    }
}
