// SHAKEDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHAKEDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::SavableDigest
use bouncycastle::crypto::Xof
use bouncycastle::util::Memoable

class SHAKEDigest {

    static public func checkBitLength(bitStrength: Int64): Int64 {
    match (bitStrength)        {
        case 128:
        case 256:
            return bitStrength;
        default:
            throw new IllegalArgumentException("'bitStrength' " + bitStrength + " not supported for SHAKE") {
    }
    }

    public func getAlgorithmName(): String {
    return "SHAKE" + fixedOutputLength
    }

    public func getDigestSize(): Int64 {
    return fixedOutputLength / 4
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return doFinal(out, outOff, getDigestSize())
    }

    public func doOutput(out: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    if (!squeezing)        {
            absorbBits(0x0F, 4) {
    }
    squeeze(out, outOff, ((long)outLen) * 8)
    return outLen
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, purpose)
    }

    public func getEncodedState(): Array<Int8> {
    let encState: Array<Int8> = Array<Int8>(state.size * 8 + dataQueue.size + 12 + 2)
    super.getEncodedState(encState)
    return encState
    }

    public func copy(): Memoable {
    return SHAKEDigest(this)
    }

    public func reset(other: Memoable) {
    let d: SHAKEDigest = (other as SHAKEDigest)
    copyIn(d)
    }

}