// ECGOST3410Parameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECGOST3410Parameters
// 模块: bouncycastle::crypto::params

use bouncycastle::asn1::ASN1ObjectIdentifier

class ECGOST3410Parameters {

    public func getPublicKeyParamSet(): ASN1ObjectIdentifier {
    return publicKeyParamSet
    }

    public func getDigestParamSet(): ASN1ObjectIdentifier {
    return digestParamSet
    }

    public func getEncryptionParamSet(): ASN1ObjectIdentifier {
    return encryptionParamSet
    }

}