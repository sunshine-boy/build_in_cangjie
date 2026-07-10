// JPAKERound1Payload.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.jpake.JPAKERound1Payload
// 模块: bouncycastle::crypto::agreement::jpake

use bouncycastle::util::Arrays
use std::math

class JPAKERound1Payload {

    public func getParticipantId(): String {
    return participantId
    }

    public func getGx1(): BigInt {
    return gx1
    }

    public func getGx2(): BigInt {
    return gx2
    }

    public func getKnowledgeProofForX1(): Array<BigInt> {
    return Array::copyOf(knowledgeProofForX1, knowledgeProofForX1.size)
    }

    public func getKnowledgeProofForX2(): Array<BigInt> {
    return Array::copyOf(knowledgeProofForX2, knowledgeProofForX2.size)
    }

}