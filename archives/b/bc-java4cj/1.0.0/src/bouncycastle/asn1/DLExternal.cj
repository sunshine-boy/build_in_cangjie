// DLExternal.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLExternal
// 模块: bouncycastle::asn1

class DLExternal {

    static public func fromSequence(seq: ASN1Sequence): DLExternal {
    return DLExternal(seq)
    }

    static public func fromVector(vector: ASN1EncodableVector): DLExternal {
    return fromSequence(DLFactory.createSequence(vector))
    }

}