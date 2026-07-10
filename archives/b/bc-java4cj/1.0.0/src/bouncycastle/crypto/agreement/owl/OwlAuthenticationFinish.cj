// OwlAuthenticationFinish.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlAuthenticationFinish
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::math::ec::ECPoint
use std::math

class OwlAuthenticationFinish {

    public func getClientId(): String {
    return clientId
    }

    public func getAlpha(): ECPoint {
    return alpha
    }

    public func getR(): BigInt {
    return r
    }

    public func getKnowledgeProofForAlpha(): ECSchnorrZKP {
    return knowledgeProofForAlpha
    }

}