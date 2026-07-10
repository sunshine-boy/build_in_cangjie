// SkeinDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SkeinDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::engines::ThreefishEngine
use bouncycastle::crypto::params::SkeinParameters
use bouncycastle::util::Memoable

class SkeinDigest {

    public func reset(other: Memoable) {
    let d: SkeinDigest = (other as SkeinDigest)
    engine.reset(d.engine)
    }

    public func copy(): Memoable {
    return SkeinDigest(this)
    }

    public func getAlgorithmName(): String {
    return "Skein-" + (engine.getBlockSize() * 8) + "-" + (engine.getOutputSize() * 8)
    }

    public func getDigestSize(): Int64 {
    return engine.getOutputSize()
    }

    public func getByteLength(): Int64 {
    return engine.getBlockSize()
    }

    public func init(params: SkeinParameters) {
    engine.init(params)
    }

    public func update(in: Int8) {
    engine.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return engine.doFinal(out, outOff)
    }

}