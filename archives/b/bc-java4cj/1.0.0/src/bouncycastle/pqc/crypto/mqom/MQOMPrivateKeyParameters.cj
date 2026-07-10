// MQOMPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::util::Arrays

class MQOMPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(encoded)
    }

    public func getPublicKey(): Array<Int8> {
    return Arrays.copyOfRange(encoded, 0, getParameters().getPublicKeySize())
    }

    public func getX(): Array<Int8> {
    let p: MQOMParameters = getParameters()
    let off: Int64 = p.getPublicKeySize()
    return Arrays.copyOfRange(encoded, off, encoded.size)
    }

    public func getPublicKeyParameters(): MQOMPublicKeyParameters {
    return new MQOMPublicKeyParameters(getParameters(), getPublicKey())
    }

}