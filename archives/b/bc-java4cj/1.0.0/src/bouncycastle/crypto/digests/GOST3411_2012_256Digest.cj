// GOST3411_2012_256Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.GOST3411_2012_256Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::util::Memoable

class GOST3411_2012_256Digest {

    public func getAlgorithmName(): String {
    return "GOST3411-2012-256"
    }

    public func getDigestSize(): Int64 {
    return 32
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let result: Array<Int8> = Array<Int8>(64)
    super.doFinal(result, 0)
    Array::copyOf(result,  32)
    return 32
    }

    public func copy(): Memoable {
    return GOST3411_2012_256Digest(this)
    }

}