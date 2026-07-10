// XMSSMTKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class XMSSMTKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let parameters: XMSSMTKeyGenerationParameters = (param as XMSSMTKeyGenerationParameters)
    prng = parameters.getRandom()
    this.params = parameters.getParameters()
    this.xmssParams = params.getXMSSParameters()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    var privateKey: XMSSMTPrivateKeyParameters
    var publicKey: XMSSMTPublicKeyParameters
    // generate XMSSMT private key
    private key */        privateKey = generatePrivateKey(new XMSSMTPrivateKeyParameters.Builder(params).build().getBDSState())
    // import to xmss
    ort to xmss */        xmssParams.getWOTSPlus().importKeys(new byte[params.getTreeDigestSize()], privateKey.getPublicSeed())
    // get root
    // get root
    let rootLayerIndex: Int64 = params.getLayers() - 1
    let otsHashAddress: OTSHashAddress = (new OTSHashAddress.Builder().withLayerAddress(rootLayerIndex)            .build() as OTSHashAddress)
    // store BDS instance of root xmss instance
    oot xmss instance */        BDS bdsRoot = new BDS(xmssParams, privateKey.getPublicSeed(), privateKey.getSecretKeySeed(), otsHashAddress)
    let root: XMSSNode = bdsRoot.getRoot()
    privateKey.getBDSState().put(rootLayerIndex, bdsRoot)
    // set XMSS^MT root / create public key
    public key */        privateKey = new XMSSMTPrivateKeyParameters.Builder(params).withSecretKeySeed(privateKey.getSecretKeySeed())            .withSecretKeyPRF(privateKey.getSecretKeyPRF()).withPublicSeed(privateKey.getPublicSeed())            .withRoot(root.getValue()).withBDSState(privateKey.getBDSState()).build()
    publicKey = new XMSSMTPublicKeyParameters.Builder(params).withRoot(root.getValue())            .withPublicSeed(privateKey.getPublicSeed()).build()
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

    public func generatePrivateKey(bdsState: BDSStateMap): XMSSMTPrivateKeyParameters {
    let n: Int64 = params.getTreeDigestSize()
    let secretKeySeed: Array<Int8> = Array<Int8>(n)
    prng.nextBytes(secretKeySeed)
    let secretKeyPRF: Array<Int8> = Array<Int8>(n)
    prng.nextBytes(secretKeyPRF)
    let publicSeed: Array<Int8> = Array<Int8>(n)
    prng.nextBytes(publicSeed)
    var privateKey: XMSSMTPrivateKeyParameters? = null
    privateKey = new XMSSMTPrivateKeyParameters.Builder(params).withSecretKeySeed(secretKeySeed)                .withSecretKeyPRF(secretKeyPRF).withPublicSeed(publicSeed)                .withBDSState(bdsState).build()
    return privateKey
    }

}