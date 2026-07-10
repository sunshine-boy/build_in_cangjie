// PKCS7Padding.cj — 自动翻译
// 源: org.bouncycastle.crypto.paddings.PKCS7Padding
// 模块: bouncycastle::crypto::paddings

use bouncycastle::crypto::InvalidCipherTextException
use std::security

class PKCS7Padding {

    public func init(random: SecureRandom) {
    // nothing to do.
    }

    public func getPaddingName(): String {
    return "PKCS7"
    }

    public func addPadding(in: Array<Int8>, inOff: Int64): Int64 {
    let code: Int8 = (in.size - inOff).toInt8()
    while (inOff < in.size) {
        in[inOff] = code
        inOff++
    }
    return code
    }

    public func padCount(in: Array<Int8>): Int64 {
    let countAsByte: Int8 = in[in.size - 1]
    let count: Int64 = countAsByte & 0xFF
    let position: Int64 = in.size - count
    let failed: Int64 = (position | (count - 1)) >> 31
    for (i in 0..in.size) {
        failed |= (in[i] ^ countAsByte) & ~((i - position) >> 31)
    }
    if (failed != 0)        {
            throw new InvalidCipherTextException("pad block corrupted") {
    }
    return count
    }

}