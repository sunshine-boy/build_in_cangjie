// DERSet.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERSet
// 模块: bouncycastle::asn1

use std::io

class DERSet {

    static public func convert(set: ASN1Set): DERSet {
    return (set.toDERObject() as DERSet)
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

    static public func checkSorted(isSorted: Bool): Bool {
    if (!isSorted)        {
            throw new IllegalStateException("DERSet elements should always be in sorted order") {
    }
    return isSorted
    }

}