// BidirectionalMap.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.BidirectionalMap
// 模块: bouncycastle::asn1::eac

use std::collection

class BidirectionalMap {

    public func getReverse(o: Any): Any {
    return reverseMap[o]
    }

    public func put(key: Any, o: Any): Any {
    reverseMap.put(o, key)
    return super.put(key, o)
    }

}