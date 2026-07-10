// KEMKDFSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.KEMKDFSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class KEMKDFSpec {

    public func getKeyAlgorithmName(): String {
    return keyAlgorithmName
    }

    public func getKeySize(): Int64 {
    return keySizeInBits
    }

    public func getKdfAlgorithm(): AlgorithmIdentifier {
    return kdfAlgorithm
    }

    public func getOtherInfo(): Array<Int8> {
    return Arrays.clone(otherInfo)
    }

}