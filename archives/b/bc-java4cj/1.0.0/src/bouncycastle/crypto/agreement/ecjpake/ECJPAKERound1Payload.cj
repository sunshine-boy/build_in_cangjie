// ECJPAKERound1Payload.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ecjpake.ECJPAKERound1Payload
// 模块: bouncycastle::crypto::agreement::ecjpake

use bouncycastle::math::ec::ECPoint

class ECJPAKERound1Payload {

    public func getParticipantId(): String {
    return participantId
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