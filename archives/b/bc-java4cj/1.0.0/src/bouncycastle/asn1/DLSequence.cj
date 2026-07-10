// DLSequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLSequence
// 模块: bouncycastle::asn1

use std::io

class DLSequence {

    static public func convert(seq: ASN1Sequence): DLSequence {
    return (seq.toDLObject() as DLSequence)
    }

    static public func fromElementsOptional(elements: Array<ASN1Encodable>): DLSequence {
    if (elements == null) {
        return null
    }
    return (if(elements.size < 1) { EMPTY } else { DLSequence(elements) })
    }

    public func getContentsLength(): Int64 {
    if (contentsLength < 0)        {
            int count = elements.size;
            int totalLength = 0;

            for (int i = 0; i < count; ++i)
            {
                ASN1Primitive dlObject = elements[i].toASN1Primitive().toDLObject();
                totalLength += dlObject.encodedLength(true) {
        ;
            }

            this.contentsLength = totalLength
    }
    return contentsLength
    }

}