// DLSet.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLSet
// 模块: bouncycastle::asn1

use std::io

class DLSet {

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