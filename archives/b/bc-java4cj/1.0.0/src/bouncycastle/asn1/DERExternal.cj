// DERExternal.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERExternal
// 模块: bouncycastle::asn1

class DERExternal {

    static public func fromSequence(seq: ASN1Sequence): DERExternal {
    return DERExternal(seq)
    }

    static public func fromVector(vector: ASN1EncodableVector): DERExternal {
    return fromSequence(DERFactory.createSequence(vector))
    }

}