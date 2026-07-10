// NTRUKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet
use bouncycastle::util::Arrays
use std::security

class NTRUKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.params = (NTRUKeyGenerationParameters)param
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let parameters: NTRUParameters = params.getParameters()
    let parameterSet: NTRUParameterSet = parameters.getParameterSet()
    let seed: Array<Int8> = Array<Int8>(parameterSet.sampleFgBytes())
    random.nextBytes(seed)
    let owcpa: NTRUOWCPA = NTRUOWCPA(parameterSet)
    let owcpaKeys: OWCPAKeyPair = owcpa.keypair(seed)
    let publicKey: Array<Int8> = owcpaKeys.publicKey
    let prfBytes: Array<Int8> = Array<Int8>(parameterSet.prfKeyBytes())
    random.nextBytes(prfBytes)
    let privateKey: Array<Int8> = Arrays.concatenate(owcpaKeys.privateKey, prfBytes)
    return new AsymmetricCipherKeyPair(            new NTRUPublicKeyParameters(parameters, publicKey),            new NTRUPrivateKeyParameters(parameters, privateKey))
    }

}