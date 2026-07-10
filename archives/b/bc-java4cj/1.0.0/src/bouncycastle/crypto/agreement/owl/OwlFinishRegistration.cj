// OwlFinishRegistration.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlFinishRegistration
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::math::ec::ECPoint
use std::math

class OwlFinishRegistration {

    public func getClientId(): String {
    return clientId
    }

    public func getPi(): BigInt {
    return pi
    }

    public func getGt(): ECPoint {
    return gt
    }

    public func getGx3(): ECPoint {
    return gx3
    }

    public func getKnowledgeProofForX3(): ECSchnorrZKP {
    return knowledgeProofForX3
    }

}