// DHStandardGroups.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.DHStandardGroups
// 模块: bouncycastle::tls::crypto

use bouncycastle::util::encoders::Hex
use std::math

class DHStandardGroups {

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    static public func fromPG(hexP: String, hexG: String): DHGroup {
    //        return new DHGroup(fromHex(hexP), null, fromHex(hexG), 0);
    //
    }

    static public func safePrimeGen2(hexP: String): DHGroup {
    return safePrimeGen2(hexP, 0)
    }

}