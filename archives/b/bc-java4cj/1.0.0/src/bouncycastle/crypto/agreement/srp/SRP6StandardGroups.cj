// SRP6StandardGroups.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups
// 模块: bouncycastle::crypto::agreement::srp

use bouncycastle::crypto::params::SRP6GroupParameters
use bouncycastle::util::encoders::Hex
use std::math

class SRP6StandardGroups {

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    static public func fromNG(hexN: String, hexG: String): SRP6GroupParameters {
    return new SRP6GroupParameters(fromHex(hexN), fromHex(hexG))
    }

}