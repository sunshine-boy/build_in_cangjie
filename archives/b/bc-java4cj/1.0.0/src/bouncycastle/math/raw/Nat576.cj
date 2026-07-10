// Nat576.cj — 自动翻译
// 源: org.bouncycastle.math.raw.Nat576
// 模块: bouncycastle::math::raw

use bouncycastle::util::Pack
use std::math

class Nat576 {

    static public func copy64(x: Array<Int64>, z: Array<Int64>) {
    z[0] = x[0]
    z[1] = x[1]
    z[2] = x[2]
    z[3] = x[3]
    z[4] = x[4]
    z[5] = x[5]
    z[6] = x[6]
    z[7] = x[7]
    z[8] = x[8]
    }

    static public func create64(): Array<Int64> {
    return Array<Int64>(9)
    }

    static public func createExt64(): Array<Int64> {
    return Array<Int64>(18)
    }

    static public func eq64(x: Array<Int64>, y: Array<Int64>): Bool {
    var i = 8
    while (i >= 0) {
        if (x[i] != y[i]) {
            return false
        }
        --i
    }
    return true
    }

    static public func fromBigInteger64(x: BigInt): Array<Int64> {
    if (x.sign() < 0 || x.bitLength() > 576)        {
            throw new IllegalArgumentException() {
    }
    let z: Array<Int64> = create64()
    // NOTE: Use a fixed number of loop iterations
    terations        for (int i = 0; i < 9; ++i)        {
            z[i] = x.longValue();
            x = x.shiftRight(64);
        }
    return z
    }

    static public func isOne64(x: Array<Int64>): Bool {
    if (x[0] != 1L) {
        return false
    }
    for (i in 0..9) {
        if (x[i] != 0L) {
            return false
        }
    }
    return true
    }

    static public func isZero64(x: Array<Int64>): Bool {
    for (i in 0..9) {
        if (x[i] != 0L) {
            return false
        }
    }
    return true
    }

    static public func toBigInteger64(x: Array<Int64>): BigInt {
    let bs: Array<Int8> = Array<Int8>(72)
    for (i in 0..9) {
        let x_i: Int64 = x[i]
        if (x_i != 0L)            {
                Pack.longToBigEndian(x_i, bs, (8 - i) << 3) {
        }
    }
    return BigInt(1, bs)
    }

}