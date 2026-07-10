// JPAKERound2Payload.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.jpake.JPAKERound2Payload
// 模块: bouncycastle::crypto::agreement::jpake

use bouncycastle::util::Arrays
use std::math

class JPAKERound2Payload {

    public func getParticipantId(): String {
    return participantId
    }

    public func getA(): BigInt {
    return a
    }

    public func getKnowledgeProofForX2s(): Array<BigInt> {
    return Array::copyOf(knowledgeProofForX2s, knowledgeProofForX2s.size)
    }

}