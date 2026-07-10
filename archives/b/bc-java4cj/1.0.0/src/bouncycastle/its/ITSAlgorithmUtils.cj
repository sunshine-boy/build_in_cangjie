// ITSAlgorithmUtils.cj — 自动翻译
// 源: org.bouncycastle.its.ITSAlgorithmUtils
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashAlgorithm
use std::collection

class ITSAlgorithmUtils {

    static public func getHashAlgorithm(oid: ASN1ObjectIdentifier): HashAlgorithm {
    return algoMap[oid]
    }

}