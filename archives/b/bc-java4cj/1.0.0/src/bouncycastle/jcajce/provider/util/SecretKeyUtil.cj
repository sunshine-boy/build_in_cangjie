// SecretKeyUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.util.SecretKeyUtil
// 模块: bouncycastle::jcajce::provider::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::internal::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::util::Integers
use std::collection

class appears {

    static public func getKeySize(oid: ASN1ObjectIdentifier): Int64 {
    let size: Int64 = keySizes[oid].toInt64()
    if (size != null)        {
            return size.intValue() {
    }
    return -1
    }

}