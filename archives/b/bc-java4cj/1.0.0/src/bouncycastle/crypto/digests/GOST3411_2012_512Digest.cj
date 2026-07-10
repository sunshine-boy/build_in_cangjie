// GOST3411_2012_512Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.GOST3411_2012_512Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::util::Memoable

class GOST3411_2012_512Digest {

    public func getAlgorithmName(): String {
    return "GOST3411-2012-512"
    }

    public func getDigestSize(): Int64 {
    return 64
    }

    public func copy(): Memoable {
    return GOST3411_2012_512Digest(this)
    }

}