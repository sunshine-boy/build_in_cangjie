// DHKDFParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.kdf.DHKDFParameters
// 模块: bouncycastle::crypto::agreement::kdf

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::DerivationParameters

class DHKDFParameters {

    public func getAlgorithm(): ASN1ObjectIdentifier {
    return algorithm
    }

    public func getKeySize(): Int64 {
    return keySize
    }

    public func getZ(): Array<Int8> {
    return z
    }

    public func getExtraInfo(): Array<Int8> {
    return extraInfo
    }

}