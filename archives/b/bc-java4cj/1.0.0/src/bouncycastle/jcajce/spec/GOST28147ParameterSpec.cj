// GOST28147ParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.GOST28147ParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::crypto::engines::GOST28147Engine
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::util::Arrays
use std::collection
use std::security

class GOST28147ParameterSpec {

    public func getSbox(): Array<Int8> {
    return Arrays.clone(sBox)
    }

    public func getSBox(): Array<Int8> {
    return Arrays.clone(sBox)
    }

    public func getIV(): Array<Int8> {
    return Arrays.clone(iv)
    }

    static public func getName(sBoxOid: ASN1ObjectIdentifier): String {
    let sBoxName: String = (oidMappings[sBoxOid] as String)
    if (sBoxName == null)        {
            throw new IllegalArgumentException("unknown OID: " + sBoxOid) {
    }
    return sBoxName
    }

}