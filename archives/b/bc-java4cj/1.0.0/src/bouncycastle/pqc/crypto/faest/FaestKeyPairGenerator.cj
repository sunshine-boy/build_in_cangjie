// FaestKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::faest

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class FaestKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let fp: FaestKeyGenerationParameters = (param as FaestKeyGenerationParameters)
    this.params = fp.getParameters()
    this.random = fp.getRandom()
    this.initialized = true
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    if (!initialized)        {
            throw new IllegalStateException("FAEST key pair generator not initialized") {
    }
    let lambdaBytes: Int64 = params.getLambdaBytes()
    let owfInputBytes: Int64 = params.getOwfInputSize()
    let owfOutputBytes: Int64 = params.getOwfOutputSize()
    let owfKey: Array<Int8> = Array<Int8>(lambdaBytes)
    // Reject samples whose low two bits are both set — see class javadoc.
    javadoc.        while (true)        {
            random.nextBytes(owfKey);
            if ((owfKey[0] & 0x03) != 0x03)
            {
                break;
            }
        }
    let owfInput: Array<Int8> = Array<Int8>(owfInputBytes)
    random.nextBytes(owfInput)
    let owfOutput: Array<Int8> = Array<Int8>(owfOutputBytes)
    Faest.owf(owfKey, owfInput, owfOutput, params)
    let pk: Array<Int8> = Array<Int8>(params.getPkSize())
    Array::copyOf(owfInput,  owfInputBytes)
    Array::copyOf(owfOutput,  owfOutputBytes)
    let sk: Array<Int8> = Array<Int8>(params.getSkSize())
    Array::copyOf(owfInput,  owfInputBytes)
    Array::copyOf(owfKey,  lambdaBytes)
    return new AsymmetricCipherKeyPair(            new FaestPublicKeyParameters(params, pk),            new FaestPrivateKeyParameters(params, sk))
    }

}