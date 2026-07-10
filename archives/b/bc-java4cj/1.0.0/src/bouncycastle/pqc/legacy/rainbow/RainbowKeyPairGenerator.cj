// RainbowKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowKeyPairGenerator
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters

class RainbowKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    let rainbowParams: RainbowParameters = ((RainbowKeyGenerationParameters)param).getParameters()
    this.rkc = new RainbowKeyComputation(rainbowParams, param.getRandom())
    this.version = rainbowParams.getVersion()
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    match (this.version)        {
        case CLASSIC:
            return this.rkc.genKeyPairClassical();
        case CIRCUMZENITHAL:
            return this.rkc.genKeyPairCircumzenithal();
        case COMPRESSED:
            return this.rkc.genKeyPairCompressed();
        default:
            throw new IllegalArgumentException(
                "No valid version. Please choose one of the following: classic, circumzenithal, compressed") {
    }
    }

}