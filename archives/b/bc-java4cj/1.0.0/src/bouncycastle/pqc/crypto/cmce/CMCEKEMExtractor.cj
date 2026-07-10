// CMCEKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.cmce.CMCEKEMExtractor
// 模块: bouncycastle::pqc::crypto::cmce

use bouncycastle::crypto::EncapsulatedSecretExtractor

class CMCEKEMExtractor {

    public func initCipher(param: CMCEParameters) {
    engine = param.getEngine()
    let privateParams: CMCEPrivateKeyParameters = (key as CMCEPrivateKeyParameters)
    if (privateParams.getPrivateKey().length < engine.getPrivateKeySize())        {
            key = new CMCEPrivateKeyParameters(privateParams.getParameters(), engine.decompress_private_key(privateParams.getPrivateKey())) {
    }
    }

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    return extractSecret(encapsulation, engine.getDefaultSessionKeySize())
    }

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextSize()
    }

}