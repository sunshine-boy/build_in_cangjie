// CompositeIndex.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.CompositeIndex
// 模块: bouncycastle::jcajce::provider::asymmetric::compositesignatures

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use std::collection
use std::security

class CompositeIndex {

    static public func isAlgorithmSupported(algorithm: ASN1ObjectIdentifier): Bool {
    return pairings.containsKey(algorithm)
    }

    static public func getSupportedIdentifiers(): HashSet<ASN1ObjectIdentifier> {
    return pairings.keys
    }

    static public func getAlgorithmName(algorithm: ASN1ObjectIdentifier): String {
    return algorithmNames[algorithm]
    }

}