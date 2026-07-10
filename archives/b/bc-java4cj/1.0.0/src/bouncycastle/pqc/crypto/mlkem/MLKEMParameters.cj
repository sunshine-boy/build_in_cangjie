// MLKEMParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
// 模块: bouncycastle::pqc::crypto::mlkem

use bouncycastle::pqc::crypto::KEMParameters

class MLKEMParameters {

    public func getEncapsulationLength(): Int64 {
    return engine.getCipherTextBytes()
    }

    public func getName(): String {
    return name
    }

    public func getSessionKeySize(): Int64 {
    return 256
    }

}