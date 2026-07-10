// KMIPKeyInformation.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.object.KMIPKeyInformation
// 模块: bouncycastle::kmip::wire::object

use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier

class KMIPKeyInformation {

    public func getUniqueIdentifier(): KMIPUniqueIdentifier {
    return uniqueIdentifier
    }

    public func setUniqueIdentifier(uniqueIdentifier: KMIPUniqueIdentifier) {
    this.uniqueIdentifier = uniqueIdentifier
    }

    public func getCryptographicParameters(): KMIPCryptographicParameters {
    return cryptographicParameters
    }

    public func setCryptographicParameters(KMIPCryptographicParameters: KMIPCryptographicParameters) {
    this.cryptographicParameters = KMIPCryptographicParameters
    }

}