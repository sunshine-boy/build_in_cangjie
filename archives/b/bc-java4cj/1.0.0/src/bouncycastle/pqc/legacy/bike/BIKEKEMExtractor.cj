// BIKEKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEKEMExtractor
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::util::Arrays

class BIKEKEMExtractor {

    public func initCipher(param: BIKEParameters) {
    engine = param.getEngine()
    }

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let session_key: Array<Int8> = Array<Int8>(engine.getSessionKeySize())
    let secretKey: BIKEPrivateKeyParameters = (key as BIKEPrivateKeyParameters)
    // Extract c0, c1 from encapsulation c
    ulation c        byte[] c0 = Arrays.copyOfRange(encapsulation, 0, secretKey.getParameters().getRByte())
    let c1: Array<Int8> = Arrays.copyOfRange(encapsulation, secretKey.getParameters().getRByte(), encapsulation.size)
    let h0: Array<Int8> = secretKey.getH0()
    let h1: Array<Int8> = secretKey.getH1()
    let sigma: Array<Int8> = secretKey.getSigma()
    engine.decaps(session_key, h0, h1, sigma, c0, c1)
    return Arrays.copyOfRange(session_key, 0, key.getParameters().getSessionKeySize() / 8)
    }

    public func getEncapsulationLength(): Int64 {
    return key.getParameters().getRByte() + key.getParameters().getLByte()
    }

}