// SHA3Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA3Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::SavableDigest
use bouncycastle::util::Memoable

class SHA3Digest {

    static public func checkBitLength(bitLength: Int64): Int64 {
    match (bitLength)        {
        case 224:
        case 256:
        case 384:
        case 512:
            return bitLength;
        default:
            throw new IllegalArgumentException("'bitLength' " + bitLength + " not supported for SHA-3") {
    }
    }

    public func getAlgorithmName(): String {
    return "SHA3-" + fixedOutputLength
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    absorbBits(0x02, 2)
    return super.doFinal(out,  outOff)
    }

    public func getEncodedState(): Array<Int8> {
    let encState: Array<Int8> = Array<Int8>(state.size * 8 + dataQueue.size + 12 + 2)
    super.getEncodedState(encState)
    return encState
    }

    public func copy(): Memoable {
    return SHA3Digest(this)
    }

    public func reset(other: Memoable) {
    let d: SHA3Digest = (other as SHA3Digest)
    copyIn(d)
    }

}