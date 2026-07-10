// EACHelper.cj — 自动翻译
// 源: org.bouncycastle.eac.operator.jcajce.EACHelper
// 模块: bouncycastle::eac::operator::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::eac::EACObjectIdentifiers
use std::collection
use std::security

class EACHelper {

    public func getSignature(oid: ASN1ObjectIdentifier): Signature {
    return createSignature((String)sigNames[oid])
    }

}