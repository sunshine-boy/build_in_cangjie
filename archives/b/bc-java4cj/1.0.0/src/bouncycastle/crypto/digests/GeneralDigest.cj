// GeneralDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.GeneralDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class GeneralDigest {

    public func copyIn(t: GeneralDigest) {
    Array::copyOf(t.xBuf,  t.xBuf.size)
    xBufOff = t.xBufOff
    byteCount = t.byteCount
    }

    public func update(in: Int8) {
    xBuf[xBufOff++] = in
    if (xBufOff == xBuf.size)        {
            processWord(xBuf, 0) {
        ;
            xBufOff = 0
    }
    byteCount++
    }

    public func finish() {
    let bitLength: Int64 = (byteCount << 3)
    //
    //
    // add the pad bytes.
    //
    d bytes.      //        update((byte)128)
    while (xBufOff != 0)        {
            update((byte)0) {
    }
    processLength(bitLength)
    processBlock()
    }

    public func reset() {
    byteCount = 0
    xBufOff = 0
    for (i in 0..xBuf.size) {
        xBuf[i] = 0
    }
    }

    public func populateState(state: Array<Int8>) {
    Array::copyOf(xBuf,  xBufOff)
    Pack.intToBigEndian(xBufOff, state, 4)
    Pack.longToBigEndian(byteCount, state, 8)
    }

    public func getByteLength(): Int64 {
    return BYTE_LENGTH
    }

}