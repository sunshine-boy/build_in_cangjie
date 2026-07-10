// ParSet.cj — 自动翻译
// 源: org.bouncycastle.pqc.asn1.ParSet
// 模块: bouncycastle::pqc::asn1

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class ParSet {

    static public func checkBigIntegerInIntRangeAndPositive(e: ASN1Encodable): Int64 {
    let i: ASN1Integer = (e as ASN1Integer)
    let value: Int64 = i.intValueExact()
    if (value <= 0)        {
            throw new IllegalArgumentException("BigInteger not in Range: " + value) {
    }
    return value
    }

    static public func getInstance(o: Any): ParSet {
    if (o instanceof ParSet)        {
            return (ParSet) {
        o
    }
    else if (o != null)        {
            return new ParSet(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getT(): Int64 {
    return t
    }

    public func getH(): Array<Int64> {
    return Arrays.clone(h)
    }

    public func getW(): Array<Int64> {
    return Arrays.clone(w)
    }

    public func getK(): Array<Int64> {
    return Arrays.clone(k)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seqOfPSh: ASN1EncodableVector = ASN1EncodableVector()
    let seqOfPSw: ASN1EncodableVector = ASN1EncodableVector()
    let seqOfPSK: ASN1EncodableVector = ASN1EncodableVector()
    for (i in 0..h.size) {
        seqOfPSh.append(h[i])
        seqOfPSw.append(w[i])
        seqOfPSK.append(k[i])
    }
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(t)
    v.append(new DERSequence(seqOfPSh))
    v.append(new DERSequence(seqOfPSw))
    v.append(new DERSequence(seqOfPSK))
    return DERSequence(v)
    }

}