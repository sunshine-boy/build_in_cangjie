// GostR3410TransportParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.GostR3410TransportParameters
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::util::Arrays

class GostR3410TransportParameters {

    static public func getInstance(obj: Any): GostR3410TransportParameters {
    if (obj instanceof GostR3410TransportParameters)        {
            return (GostR3410TransportParameters) {
        obj
    }
    if (obj != null)        {
            return new GostR3410TransportParameters(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getEncryptionParamSet(): ASN1ObjectIdentifier {
    return encryptionParamSet
    }

    public func getEphemeralPublicKey(): SubjectPublicKeyInfo {
    return ephemeralPublicKey
    }

    public func getUkm(): Array<Int8> {
    return Arrays.clone(ukm)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(encryptionParamSet)
    if (ephemeralPublicKey != null)        {
            v.append(new DERTaggedObject(false, 0, ephemeralPublicKey)) {
    }
    v.append(new DEROctetString(ukm))
    return DERSequence(v)
    }

}