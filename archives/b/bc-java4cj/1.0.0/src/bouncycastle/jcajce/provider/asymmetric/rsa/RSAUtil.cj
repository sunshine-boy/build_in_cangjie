// RSAUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.RSAUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::util::Fingerprint
use std::math
use std::security

interface for {

    static public func isRsaOid(algOid: ASN1ObjectIdentifier): Bool {
    var i = 0
    while (i != rsaOids.size) {
        if (algOid == rsaOids[i]) {
            return true
        }
        i++
    }
    return false
    }

}