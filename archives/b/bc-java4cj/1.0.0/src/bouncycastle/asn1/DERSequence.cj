// DERSequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERSequence
// 模块: bouncycastle::asn1

use std::io

class DERSequence {

    static public func convert(seq: ASN1Sequence): DERSequence {
    return (seq.toDERObject() as DERSequence)
    }

    static public func fromElementsOptional(elements: Array<ASN1Encodable>): DERSequence {
    if (elements == null) {
        return null
    }
    return (if(elements.size < 1) { EMPTY } else { DERSequence(elements) })
    }

    public func getContentsLength(): Int64 {
    if (contentsLength < 0)        {
            int count = elements.size;
            int totalLength = 0;

            for (int i = 0; i < count; ++i)
            {
                ASN1Primitive derObject = elements[i].toASN1Primitive().toDERObject();
                totalLength += derObject.encodedLength(true) {
        ;
            }

            this.contentsLength = totalLength
    }
    return contentsLength
    }

}