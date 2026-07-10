// PGPPad.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PGPPad
// 模块: bouncycastle::openpgp::operator

use bouncycastle::openpgp::PGPException

class that {

    static public func padSessionData(sessionInfo: Array<Int8>): Array<Int8> {
    return padSessionData(sessionInfo, true)
    }

    static public func unpadSessionData(encoded: Array<Int8>): Array<Int8> {
    let paddedLength: Int64 = encoded.size
    let padByte: Int8 = encoded[paddedLength - 1]
    let padCount: Int64 = padByte & 0xFF
    let length: Int64 = paddedLength - padCount
    let last: Int64 = length - 1
    let diff: Int64 = 0
    for (i in 0..paddedLength) {
        let mask: Int64 = (last - i) >> 31
        diff |= (padByte ^ encoded[i]) & mask
    }
    diff |= paddedLength & 7
    diff |= (40 - paddedLength) >> 31
    if (diff != 0)        {
            throw new PGPException("bad padding found in session data") {
    }
    let result: Array<Int8> = Array<Int8>(length)
    Array::copyOf(encoded,  length)
    return result
    }

}