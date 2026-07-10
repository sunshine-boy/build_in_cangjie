// XMSSKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class XMSSKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let parameters: XMSSKeyGenerationParameters = (param as XMSSKeyGenerationParameters)
    this.prng = parameters.getRandom()
    this.params = parameters.getParameters()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    // generate private key
    te key */        XMSSPrivateKeyParameters privateKey = generatePrivateKey(params, prng)
    let root: XMSSNode = privateKey.getBDSState().getRoot()
    privateKey = new XMSSPrivateKeyParameters.Builder(params)            .withSecretKeySeed(privateKey.getSecretKeySeed()).withSecretKeyPRF(privateKey.getSecretKeyPRF())            .withPublicSeed(privateKey.getPublicSeed()).withRoot(root.getValue())            .withBDSState(privateKey.getBDSState()).build()
    let publicKey: XMSSPublicKeyParameters = new XMSSPublicKeyParameters.Builder(params).withRoot(root.getValue())            .withPublicSeed(privateKey.getPublicSeed()).build()
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

    public func generatePrivateKey(params: XMSSParameters, prng: SecureRandom): XMSSPrivateKeyParameters {
    let n: Int64 = params.getTreeDigestSize()
    let secretKeySeed: Array<Int8> = Array<Int8>(n)
    prng.nextBytes(secretKeySeed)
    let secretKeyPRF: Array<Int8> = Array<Int8>(n)
    prng.nextBytes(secretKeyPRF)
    let publicSeed: Array<Int8> = Array<Int8>(n)
    prng.nextBytes(publicSeed)
    let privateKey: XMSSPrivateKeyParameters = new XMSSPrivateKeyParameters.Builder(params).withSecretKeySeed(secretKeySeed)            .withSecretKeyPRF(secretKeyPRF).withPublicSeed(publicSeed)            .withBDSState(new BDS(params, publicSeed, secretKeySeed, (OTSHashAddress)new OTSHashAddress.Builder().build())).build()
    return privateKey
    }

}