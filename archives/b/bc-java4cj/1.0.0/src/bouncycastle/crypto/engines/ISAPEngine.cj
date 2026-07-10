// ISAPEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ISAPEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Pack

class ISAPEngine {

    public func init() {
    npub64 = new long[getLongSize(npub.size)]
    k64 = new long[getLongSize(k.size)]
    Pack.bigEndianToLong(npub, 0, npub64)
    Pack.bigEndianToLong(k, 0, k64)
    }

    public func absorbMacBlock(input: Array<Int8>, inOff: Int64) {
    mac.x0 ^= Pack.bigEndianToLong(input, inOff)
    mac.p(12)
    }

    public func absorbFinalAADBlock() {
    for (i in 0..m_aadPos) {
        mac.x0 ^= (m_aad[i] & 0xFFL) << ((7 - i) << 3)
    }
    mac.x0 ^= 0x80L << ((7 - m_aadPos) << 3)
    mac.p(12)
    mac.x4 ^= 1L
    }

    public func processMACFinal(input: Array<Int8>, inOff: Int64, len: Int64, tag: Array<Int8>) {
    for (i in 0..len) {
        mac.x0 ^= (input[inOff++] & 0xFFL) << ((7 - i) << 3)
    }
    mac.x0 ^= 0x80L << ((7 - len) << 3)
    mac.p(12)
    // Derive K*
    // Derive K*
    Pack.longToBigEndian(mac.x0, tag, 0)
    Pack.longToBigEndian(mac.x1, tag, 8)
    let tmp_x2: Int64 = mac.x2, tmp_x3 = mac.x3, tmp_x4 = mac.x4
    isap_rk(mac, ISAP_IV2_64, tag, KEY_SIZE)
    mac.x2 = tmp_x2
    mac.x3 = tmp_x3
    mac.x4 = tmp_x4
    // Squeeze tag
    Squeeze tag            mac.p(12)
    Pack.longToBigEndian(mac.x0, tag, 0)
    Pack.longToBigEndian(mac.x1, tag, 8)
    }

    public func isap_rk(p: AsconPermutationFriend.AsconPermutation, iv64: Int64, y: Array<Int8>, ylen: Int64) {
    // Init state
    / Init state            p[k64[0]] = k64[1], iv64, 0L, 0L
    p.p(12)
    // Absorb Y
    // Absorb Y
    for (i in 0..(ylen << 3) - 1) {
        p.x0 ^= ((((y[i >>> 3] >>> (7 - (i & 7))) & 0x01) << 7) & 0xFFL) << 56
        PX2(p)
    }
    p.x0 ^= (((y[ylen - 1]) & 0x01L) << 7) << 56
    p.p(12)
    }

    public func processEncBlock(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    Pack.longToBigEndian(Pack.bigEndianToLong(input, inOff) ^ p.x0, output, outOff)
    PX1(p)
    }

    public func processEncFinalBlock(output: Array<Int8>, outOff: Int64) {
    // Encrypt final m block
    al m block */            byte[] xo = Pack.longToLittleEndian(p.x0)
    Bytes.xor(m_bufPos, xo, BlockSize - m_bufPos, m_buf, 0, output, outOff)
    }

    public func reset() {
    // Init state
    / Init state            isap_rk(p, ISAP_IV3_64, npub, IV_SIZE)
    p.x3 = npub64[0]
    p.x4 = npub64[1]
    PX1(p)
    // Init State for mac
    tate for mac            mac[npub64[0]] = npub64[1], ISAP_IV1_64, 0L, 0L
    mac.p(12)
    }

    public func getLongSize(x: Int64): Int64 {
    return ((x + 7) >>> 3)
    }

    public func byteToShortXor(input: Array<Int8>, inOff: Int64, output: Array<Int16>, outLen: Int64) {
    for (i in 0..outLen) {
        output[i] ^= Pack.littleEndianToShort(input, inOff + (i << 1))
    }
    }

    public func ROL16(a: Int16, offset: Int64): Int16 {
    return (((a & 0xFFFF) << offset) ^ ((a & 0xFFFF) >>> (16 - offset))).toInt16()
    }

    public func processBufferAAD(input: Array<Int8>, inOff: Int64) {
    ISAPAEAD.absorbMacBlock(input, inOff)
    }

    public func processFinalAAD() {
    ISAPAEAD.absorbFinalAADBlock()
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD3(nextState, isDoFinal)
    }

    public func processBufferEncrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    ISAPAEAD.processEncBlock(input, inOff, output, outOff)
    ISAPAEAD.absorbMacBlock(output, outOff)
    }

    public func processBufferDecrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    ISAPAEAD.processEncBlock(input, inOff, output, outOff)
    ISAPAEAD.absorbMacBlock(input, inOff)
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    ISAPAEAD.processEncFinalBlock(output, outOff)
    if (forEncryption)        {
            ISAPAEAD.processMACFinal(output, outOff, m_bufPos, mac) {
    }
    else        {
            ISAPAEAD.processMACFinal(m_buf, 0, m_bufPos, mac);
        }
    }

}