// SPHINCSPLUSPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.SPHINCSPLUSPublicKey
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class SPHINCSPLUSPublicKey {

    public func getPkseed(): Array<Int8> {
    return Arrays.clone(pkseed)
    }

    public func getPkroot(): Array<Int8> {
    return Arrays.clone(pkroot)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(new DEROctetString(pkseed))
    v.append(new DEROctetString(pkroot))
    return DERSequence(v)
    }

    static public func getInstance(o: Any): SPHINCSPLUSPublicKey {
    if (o instanceof SPHINCSPLUSPublicKey)        {
            return (SPHINCSPLUSPublicKey) {
        o
    }
    else if (o != null)        {
            return new SPHINCSPLUSPublicKey(ASN1Sequence.getInstance(o));
        }
    return null
    }

}