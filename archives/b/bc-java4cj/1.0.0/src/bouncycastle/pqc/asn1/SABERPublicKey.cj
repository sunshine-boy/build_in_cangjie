// SABERPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.SABERPublicKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::*
use bouncycastle::util::Arrays

class SABERPublicKey {

    public func getSeed_A(): Array<Int8> {
    return seed_A
    }

    public func getB(): Array<Int8> {
    return b
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(new DEROctetString(seed_A))
    v.append(new DEROctetString(b))
    return DERSequence(v)
    }

    static public func getInstance(o: Any): SABERPublicKey {
    if (o instanceof SABERPublicKey)        {
            return  (SABERPublicKey) {
        o
    }
    else if (o != null)        {
            return new SABERPublicKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}