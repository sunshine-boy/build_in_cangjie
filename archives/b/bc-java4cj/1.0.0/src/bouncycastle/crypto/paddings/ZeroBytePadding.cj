// ZeroBytePadding.cj — 自动翻译
// 源: org.bouncycastle.crypto.paddings.ZeroBytePadding
// 模块: bouncycastle::crypto::paddings

use bouncycastle::crypto::InvalidCipherTextException
use std::security

class ZeroBytePadding {

    public func init(random: SecureRandom) {
    // nothing to do.
    }

    public func getPaddingName(): String {
    return "ZeroByte"
    }

    public func addPadding(in: Array<Int8>, inOff: Int64): Int64 {
    let added: Int64 = (in.size - inOff)
    while (inOff < in.size)        {
            in[inOff] = (byte) {
        0
        inOff++
    }
    return added
    }

    public func padCount(in: Array<Int8>): Int64 {
    let count: Int64 = 0, still00Mask = -1
    let i: Int64 = in.size
    while (--i >= 0)        {
            int next = in[i] & 0xFF;
            int match00Mask = ((next ^ 0x00) - 1) {
        >> 31
        still00Mask &= match00Mask
        count -= still00Mask
    }
    return count
    }

}