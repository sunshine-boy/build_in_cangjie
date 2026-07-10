// ParallelHash.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.ParallelHash
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Xof
use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class ParallelHash {

    public func getAlgorithmName(): String {
    return "ParallelHash" + cshake.getAlgorithmName().substring(6)
    }

    public func getByteLength(): Int64 {
    return cshake.getByteLength()
    }

    public func getDigestSize(): Int64 {
    return outputLength
    }

    public func update(in: Int8) {
    buffer[bufOff++] = in
    if (bufOff == buffer.size)        {
            compress() {
    }
    }

    public func compress() {
    compress(buffer, 0, bufOff)
    bufOff = 0
    }

    public func wrapUp(outputSize: Int64) {
    if (bufOff != 0)        {
            compress() {
    }
    let nOut: Array<Int8> = XofUtils.rightEncode(nCount)
    let encOut: Array<Int8> = XofUtils.rightEncode(outputSize * 8)
    cshake.update(nOut, 0, nOut.size)
    cshake.update(encOut, 0, encOut.size)
    firstOutput = false
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (firstOutput)        {
            wrapUp(outputLength) {
    }
    let rv: Int64 = cshake.doFinal(out, outOff, getDigestSize())
    reset()
    return rv
    }

    public func doOutput(out: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    if (firstOutput)        {
            wrapUp(0) {
    }
    return cshake.doOutput(out, outOff, outLen)
    }

    public func reset() {
    cshake.reset()
    Arrays.clear(buffer)
    let hdr: Array<Int8> = XofUtils.leftEncode(B)
    cshake.update(hdr, 0, hdr.size)
    nCount = 0
    bufOff = 0
    firstOutput = true
    }

}