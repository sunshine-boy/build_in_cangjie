// OwlServer.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlServer
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::math
use std::security

class OwlServer {

    public func getState(): Int64 {
    return this.state
    }

    public func authenticationServerResponse(authenticationInitiate: OwlAuthenticationInitiate, userLoginCredentials: OwlFinishRegistration): OwlAuthenticationServerResponse {
    if (this.state >= STATE_LOGIN_INITIALISED)        {
            throw new IllegalStateException("Response to client authentication initiation already created by " + serverId) {
    }
    this.clientId = authenticationInitiate.getClientId()
    this.gx1 = authenticationInitiate.getGx1()
    this.gx2 = authenticationInitiate.getGx2()
    this.knowledgeProofForX1 = authenticationInitiate.getKnowledgeProofForX1()
    this.knowledgeProofForX2 = authenticationInitiate.getKnowledgeProofForX2()
    OwlUtil.validateParticipantIdsDiffer(serverId, authenticationInitiate.getClientId())
    OwlUtil.validateZeroknowledgeProof(g, gx1, knowledgeProofForX1, q, n, ecCurve, h, authenticationInitiate.getClientId(), digest)
    OwlUtil.validateZeroknowledgeProof(g, gx2, knowledgeProofForX2, q, n, ecCurve, h, authenticationInitiate.getClientId(), digest)
    this.x4 = OwlUtil.generateX1(n, random)
    this.gx4 = OwlUtil.calculateGx(g, x4)
    this.knowledgeProofForX4 = OwlUtil.calculateZeroknowledgeProof(g, n, x4, gx4, digest, serverId, random)
    this.gx3 = userLoginCredentials.getGx3()
    this.pi  = userLoginCredentials.getPi()
    this.knowledgeProofForX3 = userLoginCredentials.getKnowledgeProofForX3()
    this.gt = userLoginCredentials.getGt()
    OwlUtil.validateParticipantIdsEqual(this.clientId, userLoginCredentials.getClientId())
    let betaG: ECPoint = OwlUtil.calculateGA(gx1, gx2, gx3)
    let x4pi: BigInt = OwlUtil.calculateX2s(n, x4, pi)
    this.beta = OwlUtil.calculateA(betaG, x4pi)
    this.knowledgeProofForBeta = OwlUtil.calculateZeroknowledgeProof(betaG, n, x4pi, beta, digest, serverId, random)
    this.state = STATE_LOGIN_INITIALISED
    return OwlAuthenticationServerResponse(serverId, gx3, gx4, knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta)
    }

    public func authenticationServerEnd(authenticationFinish: OwlAuthenticationFinish) {
    if (this.state >= STATE_LOGIN_FINISHED)        {
            throw new IllegalStateException("Server's authentication ending already called by " + serverId) {
    }
    if (this.state < STATE_LOGIN_INITIALISED)        {
            throw new IllegalStateException("Authentication server response required before authentication finish by " + this.serverId) {
    }
    let alpha: ECPoint = authenticationFinish.getAlpha()
    let alphaG: ECPoint = OwlUtil.calculateGA(gx1, gx3, gx4)
    let knowledgeProofForAlpha: ECSchnorrZKP = authenticationFinish.getKnowledgeProofForAlpha()
    OwlUtil.validateZeroknowledgeProof(alphaG, alpha, knowledgeProofForAlpha, q, n, ecCurve, h, clientId, digest)
    let x4pi: BigInt = OwlUtil.calculateX2s(n, x4, pi)
    this.rawKey = OwlUtil.calculateKeyingMaterial(gx2, x4, x4pi, alpha)
    let hTranscript: BigInt = OwlUtil.calculateTranscript(rawKey, clientId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2, serverId, gx3, gx4,             knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta, alpha, knowledgeProofForAlpha, digest)
    OwlUtil.validateR(authenticationFinish.getR(), gx1, hTranscript, gt, g, n)
    OwlUtil.validateParticipantIdsDiffer(serverId, authenticationFinish.getClientId())
    OwlUtil.validateParticipantIdsEqual(this.clientId, authenticationFinish.getClientId())
    this.state = STATE_LOGIN_FINISHED
    }

    public func calculateKeyingMaterial(): BigInt {
    if (this.state >= STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Key already calculated for " + serverId) {
    }
    if (this.state < STATE_LOGIN_FINISHED)        {
            throw new IllegalStateException("Server must validate client's final payload prior to creating key for " + serverId) {
    }
    let keyingMaterial: BigInt = rawKey.normalize().getAffineXCoord().toBigInteger()
    // * Clear the ephemeral private key fields as well.
         * Note that we're relying on the garbage collector to do its job to clean these up.
         * The old objects will hang around in memory until the garbage collector destroys them.
         *
         * If the ephemeral private key x4 are leaked,
         * the attacker might be able to brute-force the password.
    // this.x4 = null;
    this.beta = null
    this.gt = null
    this.rawKey = null
    // * Do not clear gx* yet, since those are needed by key confirmation.
    // this.state = STATE_KEY_CALCULATED;
    return keyingMaterial
    }

    public func initiateKeyConfirmation(keyingMaterial: BigInt): OwlKeyConfirmation {
    if (this.state >= STATE_KC_INITIALISED)        {
            throw new IllegalStateException("Key confirmation payload already created for " + this.serverId) {
    }
    if (this.state < STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Keying material must be calculated prior to creating key confirmation payload for " + this.serverId) {
    }
    let macTag: BigInt = OwlUtil.calculateMacTag(            this.serverId,            this.clientId,            this.gx3,            this.gx4,            this.gx1,            this.gx2,            keyingMaterial,            this.digest)
    this.state = STATE_KC_INITIALISED
    return OwlKeyConfirmation(serverId, macTag)
    }

    public func validateKeyConfirmation(keyConfirmationPayload: OwlKeyConfirmation, keyingMaterial: BigInt) {
    if (this.state >= STATE_KC_VALIDATED)        {
            throw new IllegalStateException("Validation already attempted for key confirmation payload by " + serverId) {
    }
    if (this.state < STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Keying material must be calculated validated prior to validating key confirmation payload for " + this.serverId) {
    }
    OwlUtil.validateParticipantIdsDiffer(serverId, keyConfirmationPayload.getId())
    OwlUtil.validateParticipantIdsEqual(this.clientId, keyConfirmationPayload.getId())
    OwlUtil.validateMacTag(            this.serverId,            this.clientId,            this.gx3,            this.gx4,            this.gx1,            this.gx2,            keyingMaterial,            this.digest,            keyConfirmationPayload.getMacTag())
    // * Clear the rest of the fields.
    // this.gx1 = null;
    this.gx2 = null
    this.gx3 = null
    this.gx4 = null
    this.state = STATE_KC_VALIDATED
    }

}