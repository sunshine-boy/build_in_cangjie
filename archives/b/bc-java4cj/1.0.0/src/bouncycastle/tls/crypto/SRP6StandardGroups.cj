// SRP6StandardGroups.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.SRP6StandardGroups
// 模块: bouncycastle::tls::crypto

use bouncycastle::util::encoders::Hex
use std::math

class SRP6StandardGroups {

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    static public func fromNG(hexN: String, hexG: String): SRP6Group {
    return new SRP6Group(fromHex(hexN), fromHex(hexG))
    }

}