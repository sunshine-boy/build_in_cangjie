// DHStandardGroups.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.DHStandardGroups
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::params::DHParameters
use bouncycastle::util::encoders::Hex
use std::math

class DHStandardGroups {

    static public func fromHex(hex: String): BigInt {
    return BigInt(1, Hex.decodeStrict(hex))
    }

    static public func fromPG(hexP: String, hexG: String): DHParameters {
    //        return new DHParameters(fromHex(hexP), fromHex(hexG));
    //
    }

    static public func safePrimeGen2(hexP: String): DHParameters {
    return safePrimeGen2(hexP, 0)
    }

}