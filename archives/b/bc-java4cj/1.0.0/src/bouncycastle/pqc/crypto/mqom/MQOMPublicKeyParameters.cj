// MQOMPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::util::Arrays

class MQOMPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(encoded)
    }

    public func getMSeedEq(): Array<Int8> {
    return Arrays.copyOfRange(encoded, 0, 2 * getParameters().getSeedSize())
    }

    public func getY(): Array<Int8> {
    let p: MQOMParameters = getParameters()
    let off: Int64 = 2 * p.getSeedSize()
    return Arrays.copyOfRange(encoded, off, encoded.size)
    }

}