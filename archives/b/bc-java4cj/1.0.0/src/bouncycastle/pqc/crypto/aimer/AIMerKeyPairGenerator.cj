// AIMerKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.AIMerKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::aimer

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class AIMerKeyPairGenerator {

    public func init(params: KeyGenerationParameters) {
    this.aimerKeyGenerationParameters = (AIMerKeyGenerationParameters)params
    this.random = params.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let pk: Array<Int8> = Array<Int8>(aimerKeyGenerationParameters.getParameters().getPublicKeyBytes())
    let sk: Array<Int8> = Array<Int8>(aimerKeyGenerationParameters.getParameters().getSecretKeyBytes())
    let AIM2_IV_SIZE: Int64 = aimerKeyGenerationParameters.getParameters().getAim2IVSize()
    let AIM2_NUM_BYTES_FIELD: Int64 = aimerKeyGenerationParameters.getParameters().getAim2NumBytesField()
    let engine: AIMerEngine = new AIMerEngine(aimerKeyGenerationParameters.getParameters())
    let tmp: Array<Int8> = Array<Int8>(AIM2_NUM_BYTES_FIELD)
    let iv: Array<Int8> = Array<Int8>(AIM2_IV_SIZE)
    random.nextBytes(tmp)
    // Fill entire sk array with random bytes
    random.nextBytes(iv)
    // Fill entire pk array with random bytes
    Array::copyOf(tmp,  AIM2_IV_SIZE)
    Array::copyOf(iv,  AIM2_IV_SIZE)
    let ciphertext: Array<Int8> = Array<Int8>(AIM2_NUM_BYTES_FIELD)
    engine.aim2(ciphertext, sk, iv)
    // Copy ciphertext to pk after IV
    after IV        Array::copyOf(ciphertext,  AIM2_NUM_BYTES_FIELD)
    Array::copyOf(pk,  AIM2_IV_SIZE + AIM2_NUM_BYTES_FIELD)
    // form keys
    form keys        AIMerPublicKeyParameters publicKey = new AIMerPublicKeyParameters(aimerKeyGenerationParameters.getParameters(), pk)
    let privateKey: AIMerPrivateKeyParameters = new AIMerPrivateKeyParameters(aimerKeyGenerationParameters.getParameters(), sk)
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

}