// Base64.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.Base64
// 模块: bouncycastle::util::encoders

use bouncycastle::util::Strings
use std::io

class for {

    static public func toBase64String(data: Array<Int8>): String {
    return toBase64String(data, 0, data.size)
    }

    static public func encode(data: Array<Int8>): Array<Int8> {
    return encode(data, 0, data.size)
    }

    static public func decode(data: Array<Int8>): Array<Int8> {
    return decode(data, 0, data.size)
    }

}