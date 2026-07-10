// SLHDSAKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::slhdsa

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class SLHDSAKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    random = param.getRandom()
    parameters = ((SLHDSAKeyGenerationParameters)param).getParameters()
    }

    public func internalGenerateKeyPair(skSeed: Array<Int8>, skPrf: Array<Int8>, pkSeed: Array<Int8>): AsymmetricCipherKeyPair {
    return SLHDSAEngine.implGenerateKeyPair(parameters, skSeed, skPrf, pkSeed)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let skSeed: Array<Int8> = sec_rand(parameters.getN())
    let skPrf: Array<Int8> = sec_rand(parameters.getN())
    let pkSeed: Array<Int8> = sec_rand(parameters.getN())
    return SLHDSAEngine.implGenerateKeyPair(parameters, skSeed, skPrf, pkSeed)
    }

    public func sec_rand(n: Int64): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(n)
    random.nextBytes(rv)
    return rv
    }

}