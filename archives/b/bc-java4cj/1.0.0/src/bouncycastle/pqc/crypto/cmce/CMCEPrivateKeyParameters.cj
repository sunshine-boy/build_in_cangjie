// CMCEPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.cmce.CMCEPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::cmce

use bouncycastle::util::Arrays

class CMCEPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func reconstructPublicKey(): Array<Int8> {
    let engine: CMCEEngine = getParameters().getEngine()
    return engine.generate_public_key_from_private_key(privateKey)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(privateKey)
    }

    public func getDelta(): Array<Int8> {
    return Arrays.copyOfRange(privateKey,0, 32)
    }

    public func getC(): Array<Int8> {
    return Arrays.copyOfRange(privateKey, 32, 32+8)
    }

    public func getG(): Array<Int8> {
    return Arrays.copyOfRange(privateKey, 40, 40+getParameters().getT()*2)
    }

    public func getAlpha(): Array<Int8> {
    return Arrays.copyOfRange(privateKey, 40+getParameters().getT()*2, privateKey.size-32)
    }

    public func getS(): Array<Int8> {
    return Arrays.copyOfRange(privateKey, privateKey.size-32, privateKey.size)
    }

}