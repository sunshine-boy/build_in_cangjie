// OidCatalogue.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.OidCatalogue
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::internal::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::nsri::NSRIObjectIdentifiers
use bouncycastle::internal::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::collection

class are {

    static public func isCCM(algorithm: ASN1ObjectIdentifier): Bool {
    return ccmAlgs.contains(algorithm)
    }

    static public func isGCM(algorithm: ASN1ObjectIdentifier): Bool {
    return gcmAlgs.contains(algorithm)
    }

    static public func isCBC128(algorithm: ASN1ObjectIdentifier): Bool {
    return cbc128Algs.contains(algorithm)
    }

    static public func isCBC64(algorithm: ASN1ObjectIdentifier): Bool {
    return cbc64Algs.contains(algorithm)
    }

    static public func isChaCha20Poly1305(algorithm: ASN1ObjectIdentifier): Bool {
    return PKCSObjectIdentifiers.id_alg_AEADChaCha20Poly1305 == algorithm
    }

    static public func isAEAD(algorithm: ASN1ObjectIdentifier): Bool {
    return isGCM(algorithm) || isCCM(algorithm)
    }

    static public func isAuthEnveloped(algorithm: ASN1ObjectIdentifier): Bool {
    return isAEAD(algorithm) || isChaCha20Poly1305(algorithm)
    }

}