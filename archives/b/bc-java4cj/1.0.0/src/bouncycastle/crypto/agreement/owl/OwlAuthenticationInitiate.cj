// OwlAuthenticationInitiate.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlAuthenticationInitiate
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::math::ec::ECPoint

class OwlAuthenticationInitiate {

    public func getClientId(): String {
    return clientId
    }

    public func getGx1(): ECPoint {
    return gx1
    }

    public func getGx2(): ECPoint {
    return gx2
    }

    public func getKnowledgeProofForX1(): ECSchnorrZKP {
    return knowledgeProofForX1
    }

    public func getKnowledgeProofForX2(): ECSchnorrZKP {
    return knowledgeProofForX2
    }

}