// ByteArrayComparator.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ByteArrayComparator
// 模块: bouncycastle::tsp::ers

use std::collection

class ByteArrayComparator {

    public func compare(l: Any, r: Any): Int64 {
    let left: Array<Int8> = (l as Array<Int8>)
    let right: Array<Int8> = (r as Array<Int8>)
    for (i in 0..left.size && i < right.size) {
        let a: Int64 = (left[i] & 0xff)
        let b: Int64 = (right[i] & 0xff)
        if (a != b) {
            return a - b
        }
    }
    return left.size - right.size
    }

}