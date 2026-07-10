// GOST3410ParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.GOST3410ParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use std::security

class GOST3410ParameterSpec {

    public func getPublicKeyParamSetName(): String {
    return ECGOST3410NamedCurves.getName(this.getPublicKeyParamSet())
    }

    public func getPublicKeyParamSet(): ASN1ObjectIdentifier {
    return publicKeyParamSet
    }

    public func getDigestParamSet(): ASN1ObjectIdentifier {
    return digestParamSet
    }

    public func getEncryptionParamSet(): ASN1ObjectIdentifier {
    return encryptionParamSet
    }

    static public func getOid(paramName: String): ASN1ObjectIdentifier {
    return ECGOST3410NamedCurves.getOID(paramName)
    }

    static public func getDigestOid(paramName: String): ASN1ObjectIdentifier {
    if (paramName.indexOf("12-512") > 0) {
        return RosstandartObjectIdentifiers.id_tc26_gost_3411_12_512
    }
    if (paramName.indexOf("12-256") > 0) {
        return RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256
    }
    return CryptoProObjectIdentifiers.gostR3411_94_CryptoProParamSet
    }

}