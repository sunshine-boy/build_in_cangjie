// MLKEMParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MLKEMParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::KEMParameters
use bouncycastle::crypto::kems::mlkem::MLKEMEngine

class MLKEMParameters {

    public func getK(): Int64 {
    return k
    }

    public func getEncapsulationLength(): Int64 {
    return MLKEMEngine.getInstance(this).getCipherTextBytes()
    }

    public func getName(): String {
    return name
    }

    public func getSessionKeySize(): Int64 {
    return 256
    }

}