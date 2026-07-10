// HKDFParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.HKDFParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::DerivationParameters
use bouncycastle::util::Arrays

class for {

    static public func skipExtractParameters(ikm: Array<final byte>, info: Array<final byte>): HKDFParameters {
    return HKDFParameters(ikm, true, null, info)
    }

    static public func defaultParameters(ikm: Array<final byte>): HKDFParameters {
    return HKDFParameters(ikm, false, null, null)
    }

    public func getIKM(): Array<Int8> {
    return Arrays.clone(ikm)
    }

    public func skipExtract(): Bool {
    return skipExtract
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getInfo(): Array<Int8> {
    return Arrays.clone(info)
    }

}