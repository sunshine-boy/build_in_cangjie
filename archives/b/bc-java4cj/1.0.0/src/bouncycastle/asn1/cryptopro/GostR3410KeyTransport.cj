// GostR3410KeyTransport.cj — 自动翻译
// 源: org.bouncycastle.asn1.cryptopro.GostR3410KeyTransport
// 模块: bouncycastle::asn1::cryptopro

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class GostR3410KeyTransport {

    static public func getInstance(obj: Any): GostR3410KeyTransport {
    if (obj instanceof GostR3410KeyTransport)        {
            return (GostR3410KeyTransport) {
        obj
    }
    if (obj != null)        {
            return new GostR3410KeyTransport(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getSessionEncryptedKey(): Gost2814789EncryptedKey {
    return sessionEncryptedKey
    }

    public func getTransportParameters(): GostR3410TransportParameters {
    return transportParameters
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(sessionEncryptedKey)
    if (transportParameters != null)        {
            v.append(new DERTaggedObject(false, 0, transportParameters)) {
    }
    return DERSequence(v)
    }

}