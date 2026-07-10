// OwlAuthenticationServerResponse.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlAuthenticationServerResponse
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::math::ec::ECPoint

class OwlAuthenticationServerResponse {

    public func getServerId(): String {
    return serverId
    }

    public func getGx3(): ECPoint {
    return gx3
    }

    public func getGx4(): ECPoint {
    return gx4
    }

    public func getKnowledgeProofForX3(): ECSchnorrZKP {
    return knowledgeProofForX3
    }

    public func getKnowledgeProofForX4(): ECSchnorrZKP {
    return knowledgeProofForX4
    }

    public func getBeta(): ECPoint {
    return beta
    }

    public func getKnowledgeProofForBeta(): ECSchnorrZKP {
    return knowledgeProofForBeta
    }

}