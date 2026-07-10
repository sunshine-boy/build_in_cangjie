// TBCPadding.cj — 自动翻译
// 源: org.bouncycastle.crypto.paddings.TBCPadding
// 模块: bouncycastle::crypto::paddings

use bouncycastle::crypto::InvalidCipherTextException
use std::security

class TBCPadding {

    public func init(random: SecureRandom) {
    // nothing to do.
    }

    public func getPaddingName(): String {
    return "TBC"
    }

    public func addPadding(in: Array<Int8>, inOff: Int64): Int64 {
    let count: Int64 = in.size - inOff
    var code: Int8
    if (inOff > 0)        {
            code = (byte)((in[inOff - 1] & 0x01) == 0 ? 0xff : 0x00) {
    }
    else        {
            code = (byte)((in[in.size - 1] & 0x01) == 0 ? 0xff : 0x00);
        }                    while (inOff < in.size)        {
            in[inOff] = code;
            inOff++;
        }
    return count
    }

    public func padCount(in: Array<Int8>): Int64 {
    let i: Int64 = in.size
    let code: Int64 = in[--i] & 0xFF, count = 1, countingMask = -1
    while (--i >= 0)        {
            int next = in[i] & 0xFF;
            int matchMask = ((next ^ code) - 1) {
        >> 31
        countingMask &= matchMask
        count -= countingMask
    }
    return count
    }

}