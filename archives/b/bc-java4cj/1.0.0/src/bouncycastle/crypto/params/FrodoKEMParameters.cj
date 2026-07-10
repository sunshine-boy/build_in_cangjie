// FrodoKEMParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.FrodoKEMParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::KEMParameters
use bouncycastle::crypto::kems::frodo::FrodoKEMEngine

class FrodoKEMParameters {

    public func getName(): String {
    return name
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize
    }

    public func getEncapsulationLength(): Int64 {
    return FrodoKEMEngine.getInstance(this).getCipherTextSize()
    }

    public func getN(): Int64 {
    return n
    }

    public func getD(): Int64 {
    return D
    }

    public func getB(): Int64 {
    return B
    }

    public func isSalted(): Bool {
    return salted
    }

    public func isAes(): Bool {
    return aes
    }

}