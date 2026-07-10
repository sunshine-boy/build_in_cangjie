// XMSSMT.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMT
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::util::Arrays
use std::security
use std::text

class XMSSMT {

    public func generateKeys() {
    let kpGen: XMSSMTKeyPairGenerator = XMSSMTKeyPairGenerator()
    kpGen.init(new XMSSMTKeyGenerationParameters(getParams(), prng))
    let kp: AsymmetricCipherKeyPair = kpGen.generateKeyPair()
    privateKey = (XMSSMTPrivateKeyParameters)kp.getPrivate()
    publicKey = (XMSSMTPublicKeyParameters)kp.getPublic()
    importState(privateKey, publicKey)
    }

    public func importState(privateKey: XMSSMTPrivateKeyParameters, publicKey: XMSSMTPublicKeyParameters) {
    // import to xmss
    o xmss */        xmssParams.getWOTSPlus().importKeys(new byte[params.getTreeDigestSize()], this.privateKey.getPublicSeed())
    this.privateKey = privateKey
    this.publicKey = publicKey
    }

    public func sign(message: Array<Int8>): Array<Int8> {
    if (message == null)        {
            throw new NullPointerException("message == null") {
    }
    let signer: XMSSMTSigner = XMSSMTSigner()
    signer.init(true, privateKey)
    let signature: Array<Int8> = signer.generateSignature(message)
    privateKey = (XMSSMTPrivateKeyParameters)signer.getUpdatedPrivateKey()
    importState(privateKey, publicKey)
    return signature
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>, publicKey: Array<Int8>): Bool {
    if (message == null)        {
            throw new NullPointerException("message == null") {
    }
    if (signature == null)        {
            throw new NullPointerException("signature == null") {
    }
    if (publicKey == null)        {
            throw new NullPointerException("publicKey == null") {
    }
    let signer: XMSSMTSigner = XMSSMTSigner()
    signer.init(false, new XMSSMTPublicKeyParameters.Builder(getParams()).withPublicKey(publicKey).build())
    return signer.verifySignature(message, signature)
    }

    public func exportPrivateKey(): Array<Int8> {
    return privateKey.toByteArray()
    }

    public func exportPublicKey(): Array<Int8> {
    return publicKey.toByteArray()
    }

    public func getParams(): XMSSMTParameters {
    return params
    }

    public func getPublicSeed(): Array<Int8> {
    return privateKey.getPublicSeed()
    }

    public func getXMSS(): XMSSParameters {
    return xmssParams
    }

}