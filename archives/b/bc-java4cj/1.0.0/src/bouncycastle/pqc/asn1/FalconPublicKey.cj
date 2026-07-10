// FalconPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.FalconPublicKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class FalconPublicKey {

    public func getH(): Array<Int8> {
    return h
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(new DEROctetString(h))
    return DERSequence(v)
    }

    static public func getInstance(o: Any): FalconPublicKey {
    if (o instanceof FalconPublicKey)        {
            return (FalconPublicKey) {
        o
    }
    else if (o != null)        {
            return new FalconPublicKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}