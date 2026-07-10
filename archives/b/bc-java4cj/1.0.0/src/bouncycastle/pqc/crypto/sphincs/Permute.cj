// Permute.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sphincs.Permute
// 模块: bouncycastle::pqc::crypto::sphincs

use bouncycastle::util::Pack

class Permute {

    static public func rotl(x: Int64, y: Int64): Int64 {
    return (x << y) | (x >>> -y)
    }

    static public func permute(rounds: Int64, x: Array<Int64>) {
    if (x.size != 16)        {
            throw new IllegalArgumentException() {
    }
    if (rounds % 2 != 0)        {
            throw new IllegalArgumentException("Number of rounds must be even") {
    }
    let x00: Int64 = x[ 0]
    let x01: Int64 = x[ 1]
    let x02: Int64 = x[ 2]
    let x03: Int64 = x[ 3]
    let x04: Int64 = x[ 4]
    let x05: Int64 = x[ 5]
    let x06: Int64 = x[ 6]
    let x07: Int64 = x[ 7]
    let x08: Int64 = x[ 8]
    let x09: Int64 = x[ 9]
    let x10: Int64 = x[10]
    let x11: Int64 = x[11]
    let x12: Int64 = x[12]
    let x13: Int64 = x[13]
    let x14: Int64 = x[14]
    let x15: Int64 = x[15]
    var i = rounds
    while (i > 0) {
        x00 += x04
        x12 = rotl(x12 ^ x00, 16)
        x08 += x12
        x04 = rotl(x04 ^ x08, 12)
        x00 += x04
        x12 = rotl(x12 ^ x00, 8)
        x08 += x12
        x04 = rotl(x04 ^ x08, 7)
        x01 += x05
        x13 = rotl(x13 ^ x01, 16)
        x09 += x13
        x05 = rotl(x05 ^ x09, 12)
        x01 += x05
        x13 = rotl(x13 ^ x01, 8)
        x09 += x13
        x05 = rotl(x05 ^ x09, 7)
        x02 += x06
        x14 = rotl(x14 ^ x02, 16)
        x10 += x14
        x06 = rotl(x06 ^ x10, 12)
        x02 += x06
        x14 = rotl(x14 ^ x02, 8)
        x10 += x14
        x06 = rotl(x06 ^ x10, 7)
        x03 += x07
        x15 = rotl(x15 ^ x03, 16)
        x11 += x15
        x07 = rotl(x07 ^ x11, 12)
        x03 += x07
        x15 = rotl(x15 ^ x03, 8)
        x11 += x15
        x07 = rotl(x07 ^ x11, 7)
        x00 += x05
        x15 = rotl(x15 ^ x00, 16)
        x10 += x15
        x05 = rotl(x05 ^ x10, 12)
        x00 += x05
        x15 = rotl(x15 ^ x00, 8)
        x10 += x15
        x05 = rotl(x05 ^ x10, 7)
        x01 += x06
        x12 = rotl(x12 ^ x01, 16)
        x11 += x12
        x06 = rotl(x06 ^ x11, 12)
        x01 += x06
        x12 = rotl(x12 ^ x01, 8)
        x11 += x12
        x06 = rotl(x06 ^ x11, 7)
        x02 += x07
        x13 = rotl(x13 ^ x02, 16)
        x08 += x13
        x07 = rotl(x07 ^ x08, 12)
        x02 += x07
        x13 = rotl(x13 ^ x02, 8)
        x08 += x13
        x07 = rotl(x07 ^ x08, 7)
        x03 += x04
        x14 = rotl(x14 ^ x03, 16)
        x09 += x14
        x04 = rotl(x04 ^ x09, 12)
        x03 += x04
        x14 = rotl(x14 ^ x03, 8)
        x09 += x14
        x04 = rotl(x04 ^ x09, 7)
        i -= 2
    }
    x[ 0] = x00
    x[ 1] = x01
    x[ 2] = x02
    x[ 3] = x03
    x[ 4] = x04
    x[ 5] = x05
    x[ 6] = x06
    x[ 7] = x07
    x[ 8] = x08
    x[ 9] = x09
    x[10] = x10
    x[11] = x11
    x[12] = x12
    x[13] = x13
    x[14] = x14
    x[15] = x15
    }

}