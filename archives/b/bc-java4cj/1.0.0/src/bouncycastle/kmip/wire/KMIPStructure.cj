// KMIPStructure.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPStructure
// 模块: bouncycastle::kmip::wire

use std::collection

class KMIPStructure {

    public func getTag(): Int64 {
    return tag
    }

    public func getType(): Int8 {
    return KMIPType.STRUCTURE
    }

    public func getLength(): Int64 {
    let totalLength: Int64 = 0
    var i = 0
    while (i != items.size) {
        let item: KMIPItem = items[i]
        let length: Int64 = item.getLength()
        totalLength += 8
        // the header
        // the body
        // the body
        if (length <= 8) {
            totalLength += 8
        }
        else            {
                if (length % 8 == 0)
                {
                    totalLength += length;
                }
                else
                {
                    totalLength += ((length / 8) + 1) * 8;
                }
            }
        i++
    }
    return totalLength
    }

    public func getValue(): KMIPItem {
    return Collections.unmodifiableList([items])
    }

    public func toKMIPItem(): KMIPItem {
    return this
    }

}