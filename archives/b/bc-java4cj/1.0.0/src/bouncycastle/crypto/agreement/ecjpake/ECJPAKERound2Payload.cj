// ECJPAKERound2Payload.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ecjpake.ECJPAKERound2Payload
// 模块: bouncycastle::crypto::agreement::ecjpake

use bouncycastle::math::ec::ECPoint

class ECJPAKERound2Payload {

    public func getParticipantId(): String {
    return participantId
    }

    public func getA(): ECPoint {
    return a
    }

    public func getKnowledgeProofForX2s(): ECSchnorrZKP {
    return knowledgeProofForX2s
    }

}