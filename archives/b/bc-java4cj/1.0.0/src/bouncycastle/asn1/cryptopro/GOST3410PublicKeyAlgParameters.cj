// GOST3410PublicKeyAlgParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.GOST3410PublicKeyAlgParameters
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers

class GOST3410PublicKeyAlgParameters {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): GOST3410PublicKeyAlgParameters {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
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

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(publicKeyParamSet)
    if (digestParamSet != null)        {
            v.add(digestParamSet) {
    }
    if (encryptionParamSet != null)        {
            v.add(encryptionParamSet) {
    }
    return DERSequence(v)
    }

}