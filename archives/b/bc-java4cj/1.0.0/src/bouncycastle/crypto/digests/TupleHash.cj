// TupleHash.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.TupleHash
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::SavableDigest
use bouncycastle::crypto::Xof
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use bouncycastle::util::Strings

class TupleHash {

    public func copyIn(original: TupleHash) {
    this.cshake.reset(original.cshake)
    this.bitLength = cshake.fixedOutputLength
    this.outputLength = bitLength * 2 / 8
    this.firstOutput = original.firstOutput
    }

    public func getAlgorithmName(): String {
    return "TupleHash" + cshake.getAlgorithmName().substring(6)
    }

    public func getByteLength(): Int64 {
    return cshake.getByteLength()
    }

    public func getDigestSize(): Int64 {
    return outputLength
    }

    public func update(in: Int8) {
    let bytes: Array<Int8> = XofUtils.encode(in)
    cshake.update(bytes, 0, bytes.size)
    }

    public func wrapUp(outputSize: Int64) {
    let encOut: Array<Int8> = XofUtils.rightEncode(outputSize * 8L)
    cshake.update(encOut, 0, encOut.size)
    firstOutput = false
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (firstOutput)        {
            wrapUp(getDigestSize()) {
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
    firstOutput = true
    }

    public func getEncodedState(): Array<Int8> {
    let cshakeState: Array<Int8> = this.cshake.getEncodedState()
    let extraState: Array<Int8> = Array<Int8>(4 + 4 + 1)
    Pack.intToBigEndian(this.bitLength, extraState, 0)
    Pack.intToBigEndian(this.outputLength, extraState, 4)
    (if(extraState[8] = this.firstOutput) { 1.toInt8() } else { 0.toInt8() })
    return Arrays.concatenate(cshakeState, extraState)
    }

    public func copy(): Memoable {
    return TupleHash(this)
    }

}