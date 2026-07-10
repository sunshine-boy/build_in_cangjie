// JPAKEParticipant.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.jpake.JPAKEParticipant
// 模块: bouncycastle::crypto::agreement::jpake

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::math
use std::security

class for {

    public func getState(): Int64 {
    return this.state
    }

    public func createRound1PayloadToSend(): JPAKERound1Payload {
    if (this.state >= STATE_ROUND_1_CREATED)        {
            throw new IllegalStateException("Round1 payload already created for " + participantId) {
    }
    this.x1 = JPAKEUtil.generateX1(q, random)
    this.x2 = JPAKEUtil.generateX2(q, random)
    this.gx1 = JPAKEUtil.calculateGx(p, g, x1)
    this.gx2 = JPAKEUtil.calculateGx(p, g, x2)
    let knowledgeProofForX1: Array<BigInt> = JPAKEUtil.calculateZeroKnowledgeProof(p, q, g, gx1, x1, participantId, digest, random)
    let knowledgeProofForX2: Array<BigInt> = JPAKEUtil.calculateZeroKnowledgeProof(p, q, g, gx2, x2, participantId, digest, random)
    this.state = STATE_ROUND_1_CREATED
    return JPAKERound1Payload(participantId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2)
    }

    public func validateRound1PayloadReceived(round1PayloadReceived: JPAKERound1Payload) {
    if (this.state >= STATE_ROUND_1_VALIDATED)        {
            throw new IllegalStateException("Validation already attempted for round1 payload for" + participantId) {
    }
    this.partnerParticipantId = round1PayloadReceived.getParticipantId()
    this.gx3 = round1PayloadReceived.getGx1()
    this.gx4 = round1PayloadReceived.getGx2()
    let knowledgeProofForX3: Array<BigInt> = round1PayloadReceived.getKnowledgeProofForX1()
    let knowledgeProofForX4: Array<BigInt> = round1PayloadReceived.getKnowledgeProofForX2()
    JPAKEUtil.validateParticipantIdsDiffer(participantId, round1PayloadReceived.getParticipantId())
    JPAKEUtil.validateGx4(gx4)
    JPAKEUtil.validateZeroKnowledgeProof(p, q, g, gx3, knowledgeProofForX3, round1PayloadReceived.getParticipantId(), digest)
    JPAKEUtil.validateZeroKnowledgeProof(p, q, g, gx4, knowledgeProofForX4, round1PayloadReceived.getParticipantId(), digest)
    this.state = STATE_ROUND_1_VALIDATED
    }

    public func createRound2PayloadToSend(): JPAKERound2Payload {
    if (this.state >= STATE_ROUND_2_CREATED)        {
            throw new IllegalStateException("Round2 payload already created for " + this.participantId) {
    }
    if (this.state < STATE_ROUND_1_VALIDATED)        {
            throw new IllegalStateException("Round1 payload must be validated prior to creating Round2 payload for " + this.participantId) {
    }
    let gA: BigInt = JPAKEUtil.calculateGA(p, gx1, gx3, gx4)
    let s: BigInt = calculateS()
    let x2s: BigInt = JPAKEUtil.calculateX2s(q, x2, s)
    let A: BigInt = JPAKEUtil.calculateA(p, q, gA, x2s)
    let knowledgeProofForX2s: Array<BigInt> = JPAKEUtil.calculateZeroKnowledgeProof(p, q, gA, A, x2s, participantId, digest, random)
    this.state = STATE_ROUND_2_CREATED
    return JPAKERound2Payload(participantId, A, knowledgeProofForX2s)
    }

    public func validateRound2PayloadReceived(round2PayloadReceived: JPAKERound2Payload) {
    if (this.state >= STATE_ROUND_2_VALIDATED)        {
            throw new IllegalStateException("Validation already attempted for round2 payload for" + participantId) {
    }
    if (this.state < STATE_ROUND_1_VALIDATED)        {
            throw new IllegalStateException("Round1 payload must be validated prior to validating Round2 payload for " + this.participantId) {
    }
    let gB: BigInt = JPAKEUtil.calculateGA(p, gx3, gx1, gx2)
    this.b = round2PayloadReceived.getA()
    let knowledgeProofForX4s: Array<BigInt> = round2PayloadReceived.getKnowledgeProofForX2s()
    JPAKEUtil.validateParticipantIdsDiffer(participantId, round2PayloadReceived.getParticipantId())
    JPAKEUtil.validateParticipantIdsEqual(this.partnerParticipantId, round2PayloadReceived.getParticipantId())
    JPAKEUtil.validateGa(gB)
    JPAKEUtil.validateZeroKnowledgeProof(p, q, gB, b, knowledgeProofForX4s, round2PayloadReceived.getParticipantId(), digest)
    this.state = STATE_ROUND_2_VALIDATED
    }

    public func calculateKeyingMaterial(): BigInt {
    if (this.state >= STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Key already calculated for " + participantId) {
    }
    if (this.state < STATE_ROUND_2_VALIDATED)        {
            throw new IllegalStateException("Round2 payload must be validated prior to creating key for " + participantId) {
    }
    let s: BigInt = calculateS()
    // * Clear the password array from memory, since we don't need it anymore.
         * 
         * Also set the field to null as a flag to indicate that the key has already been calculated.
    lated.         */        password.fill((char)0)
    this.password = null
    let keyingMaterial: BigInt = JPAKEUtil.calculateKeyingMaterial(p, q, gx4, x2, s, b)
    // * Clear the ephemeral private key fields as well.
         * Note that we're relying on the garbage collector to do its job to clean these up.
         * The old objects will hang around in memory until the garbage collector destroys them.
         * 
         * If the ephemeral private keys x1 and x2 are leaked,
         * the attacker might be able to brute-force the password.
    sword.         */        this.x1 = null
    this.x2 = null
    this.b = null
    // * Do not clear gx* yet, since those are needed by round 3.
    und 3.         */        this.state = STATE_KEY_CALCULATED
    return keyingMaterial
    }

    public func createRound3PayloadToSend(keyingMaterial: BigInt): JPAKERound3Payload {
    if (this.state >= STATE_ROUND_3_CREATED)        {
            throw new IllegalStateException("Round3 payload already created for " + this.participantId) {
    }
    if (this.state < STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Keying material must be calculated prior to creating Round3 payload for " + this.participantId) {
    }
    let macTag: BigInt = JPAKEUtil.calculateMacTag(            this.participantId,            this.partnerParticipantId,            this.gx1,            this.gx2,            this.gx3,            this.gx4,            keyingMaterial,            this.digest)
    this.state = STATE_ROUND_3_CREATED
    return JPAKERound3Payload(participantId, macTag)
    }

    public func validateRound3PayloadReceived(round3PayloadReceived: JPAKERound3Payload, keyingMaterial: BigInt) {
    if (this.state >= STATE_ROUND_3_VALIDATED)        {
            throw new IllegalStateException("Validation already attempted for round3 payload for" + participantId) {
    }
    if (this.state < STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Keying material must be calculated validated prior to validating Round3 payload for " + this.participantId) {
    }
    JPAKEUtil.validateParticipantIdsDiffer(participantId, round3PayloadReceived.getParticipantId())
    JPAKEUtil.validateParticipantIdsEqual(this.partnerParticipantId, round3PayloadReceived.getParticipantId())
    JPAKEUtil.validateMacTag(            this.participantId,            this.partnerParticipantId,            this.gx1,            this.gx2,            this.gx3,            this.gx4,            keyingMaterial,            this.digest,            round3PayloadReceived.getMacTag())
    // * Clear the rest of the fields.
    of the fields.         */        this.gx1 = null
    this.gx2 = null
    this.gx3 = null
    this.gx4 = null
    this.state = STATE_ROUND_3_VALIDATED
    }

    public func calculateS(): BigInt {
    try        {
            return JPAKEUtil.calculateS(q, password);
        }
    catch (CryptoException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

}