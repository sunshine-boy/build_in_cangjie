// SkeinMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.SkeinMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::digests::SkeinEngine
use bouncycastle::crypto::engines::ThreefishEngine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::SkeinParameters

class SkeinMac {

    public func getAlgorithmName(): String {
    return "Skein-MAC-" + (engine.getBlockSize() * 8) + "-" + (engine.getOutputSize() * 8)
    }

    public func init(params: CipherParameters) {
    var skeinParameters: SkeinParameters
    if (params instanceof SkeinParameters)        {
            skeinParameters = (SkeinParameters) {
        params
    }
    else if (params instanceof KeyParameter)        {
            skeinParameters = new SkeinParameters.Builder().setKey(((KeyParameter)params).getKey()).build();
        }
    else        {
            throw new IllegalArgumentException("Invalid parameter passed to Skein MAC init - "
                + params.type.getName());
        }
    if (skeinParameters.getKey() == null)        {
            throw new IllegalArgumentException("Skein MAC requires a key parameter.") {
    }
    engine.init(skeinParameters)
    }

    public func getMacSize(): Int64 {
    return engine.getOutputSize()
    }

    public func reset() {
    engine.reset()
    }

    public func update(in: Int8) {
    engine.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return engine.doFinal(out, outOff)
    }

}