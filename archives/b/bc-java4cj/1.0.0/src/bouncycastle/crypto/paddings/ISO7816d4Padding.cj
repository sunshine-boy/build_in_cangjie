// ISO7816d4Padding.cj — 自动翻译
// 源: org.bouncycastle.crypto.paddings.ISO7816d4Padding
// 模块: bouncycastle::crypto::paddings

use bouncycastle::crypto::InvalidCipherTextException
use std::security

class ISO7816d4Padding {

    public func init(random: SecureRandom) {
    // nothing to do.
    }

    public func getPaddingName(): String {
    return "ISO7816-4"
    }

    public func addPadding(in: Array<Int8>, inOff: Int64): Int64 {
    let added: Int64 = (in.size - inOff)
    in [inOff]= (byte) 0x80
    inOff ++
    while (inOff < in.size)        {
            in[inOff] = (byte) {
        0
        inOff++
    }
    return added
    }

    public func padCount(in: Array<Int8>): Int64 {
    let position: Int64 = -1, still00Mask = -1
    let i: Int64 = in.size
    while (--i >= 0)        {
            int next = in[i] & 0xFF;
            int match00Mask = ((next ^ 0x00) - 1) >> 31;
            int match80Mask = ((next ^ 0x80) - 1) >> 31;
            position ^= (i ^ position) & (still00Mask & match80Mask) {
        still00Mask &= match00Mask
    }
    if (position < 0)        {
            throw new InvalidCipherTextException("pad block corrupted") {
    }
    return in.size - position
    }

}