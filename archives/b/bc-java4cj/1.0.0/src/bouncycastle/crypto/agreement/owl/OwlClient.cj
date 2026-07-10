// OwlClient.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlClient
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

class is {

    public func getState(): Int64 {
    return this.state
    }

    public func authenticationInitiate(): OwlAuthenticationInitiate {
    if (this.state >= STATE_LOGIN_INITIALISED)        {
            throw new IllegalStateException("Login already initiated by " + clientId) {
    }
    this.t = calculateT()
    this.pi = calculatePi()
    this.x1 = OwlUtil.generateX1(n, random)
    this.x2 = OwlUtil.generateX1(n, random)
    this.gx1 = OwlUtil.calculateGx(g, x1)
    this.gx2 = OwlUtil.calculateGx(g, x2)
    this.knowledgeProofForX1 = OwlUtil.calculateZeroknowledgeProof(g, n, x1, gx1, digest, clientId, random)
    this.knowledgeProofForX2 = OwlUtil.calculateZeroknowledgeProof(g, n, x2, gx2, digest, clientId, random)
    this.state = STATE_LOGIN_INITIALISED
    return OwlAuthenticationInitiate(clientId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2)
    }

    public func authenticationFinish(authenticationServerResponse: OwlAuthenticationServerResponse): OwlAuthenticationFinish {
    if (this.state >= STATE_LOGIN_FINISHED)        {
            throw new IllegalStateException("Login authentication already finished by: " + clientId) {
    }
    if (this.state < STATE_LOGIN_INITIALISED)        {
            throw new IllegalStateException("Must initialise login authentication before calling authentication finish for: " + clientId) {
    }
    this.serverId = authenticationServerResponse.getServerId()
    this.gx3 = authenticationServerResponse.getGx3()
    this.gx4 = authenticationServerResponse.getGx4()
    let beta: ECPoint = authenticationServerResponse.getBeta()
    let knowledgeProofForX3: ECSchnorrZKP = authenticationServerResponse.getKnowledgeProofForX3()
    let knowledgeProofForX4: ECSchnorrZKP = authenticationServerResponse.getKnowledgeProofForX4()
    let knowledgeProofForBeta: ECSchnorrZKP = authenticationServerResponse.getKnowledgeProofForBeta()
    let betaG: ECPoint = OwlUtil.calculateGA(gx1, gx2, gx3)
    OwlUtil.validateParticipantIdsDiffer(clientId, authenticationServerResponse.getServerId())
    OwlUtil.validateZeroknowledgeProof(g, gx3, knowledgeProofForX3, q, n, ecCurve, h, authenticationServerResponse.getServerId(), digest)
    OwlUtil.validateZeroknowledgeProof(g, gx4, knowledgeProofForX4, q, n, ecCurve, h, authenticationServerResponse.getServerId(), digest)
    OwlUtil.validateZeroknowledgeProof(betaG, beta, knowledgeProofForBeta, q, n, ecCurve, h, authenticationServerResponse.getServerId(), digest)
    let alphaG: ECPoint = OwlUtil.calculateGA(gx1, gx3, gx4)
    let x2pi: BigInt = OwlUtil.calculateX2s(n, x2, pi)
    let alpha: ECPoint = OwlUtil.calculateA(alphaG, x2pi)
    let knowledgeProofForAlpha: ECSchnorrZKP = OwlUtil.calculateZeroknowledgeProof(alphaG, n, x2pi, alpha, digest, clientId, random)
    this.rawKey = OwlUtil.calculateKeyingMaterial(gx4, x2, x2pi, beta)
    let hTranscript: BigInt = OwlUtil.calculateTranscript(rawKey, clientId, gx1, gx2, knowledgeProofForX1, knowledgeProofForX2, serverId, gx3, gx4,             knowledgeProofForX3, knowledgeProofForX4, beta, knowledgeProofForBeta, alpha, knowledgeProofForAlpha, digest)
    let r: BigInt = OwlUtil.calculateR(x1, t, hTranscript, n)
    this.state = STATE_LOGIN_FINISHED
    return OwlAuthenticationFinish(clientId, alpha, knowledgeProofForAlpha, r)
    }

    public func calculateKeyingMaterial(): BigInt {
    if (this.state >= STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Key already calculated for " + clientId) {
    }
    if (this.state < STATE_LOGIN_FINISHED)        {
            throw new IllegalStateException("Login authentication must be finished prior to creating key for " + clientId) {
    }
    // * Clear the password array from memory, since we don't need it anymore.
         *
         * Also set the field to null as a flag to indicate that the key has already been calculated.
    // Arrays.fill(password, (char)0);
    this.password = null
    let keyingMaterial: BigInt = rawKey.normalize().getAffineXCoord().toBigInteger()
    // * Clear the ephemeral private key fields as well.
         * Note that we're relying on the garbage collector to do its job to clean these up.
         * The old objects will hang around in memory until the garbage collector destroys them.
         *
         * If the ephemeral private keys x1 and x2 are leaked,
         * the attacker might be able to brute-force the password.
    // this.x1 = null;
    this.x2 = null
    this.t = null
    this.pi = null
    this.rawKey = null
    // * Do not clear gx* yet, since those are needed by key confirmation.
    // this.state = STATE_KEY_CALCULATED;
    return keyingMaterial
    }

    public func initiateKeyConfirmation(keyingMaterial: BigInt): OwlKeyConfirmation {
    if (this.state >= STATE_KC_INITIALISED)        {
            throw new IllegalStateException("Key Confirmation already initiated for " + this.clientId) {
    }
    if (this.state < STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Keying material must be calculated prior to initialising key confirmation for " + this.clientId) {
    }
    let macTag: BigInt = OwlUtil.calculateMacTag(            this.clientId,            this.serverId,            this.gx1,            this.gx2,            this.gx3,            this.gx4,            keyingMaterial,            this.digest)
    this.state = STATE_KC_INITIALISED
    return OwlKeyConfirmation(clientId, macTag)
    }

    public func validateKeyConfirmation(keyConfirmationPayload: OwlKeyConfirmation, keyingMaterial: BigInt) {
    if (this.state >= STATE_KC_VALIDATED)        {
            throw new IllegalStateException("Validation already attempted for this payload for" + clientId) {
    }
    if (this.state < STATE_KEY_CALCULATED)        {
            throw new IllegalStateException("Keying material must be calculated prior to validating this payload for " + this.clientId) {
    }
    OwlUtil.validateParticipantIdsDiffer(clientId, keyConfirmationPayload.getId())
    OwlUtil.validateParticipantIdsEqual(this.serverId, keyConfirmationPayload.getId())
    OwlUtil.validateMacTag(            this.clientId,            this.serverId,            this.gx1,            this.gx2,            this.gx3,            this.gx4,            keyingMaterial,            this.digest,            keyConfirmationPayload.getMacTag())
    // * Clear the rest of the fields.
    // this.gx1 = null;
    this.gx2 = null
    this.gx3 = null
    this.gx4 = null
    this.state = STATE_KC_VALIDATED
    }

    public func calculateT(): BigInt {
    try         {
            // t = H(username||password). Prepend each item with its byte length (int) to set clear boundary
            return OwlUtil.calculateT(n, 
                    clientId.getBytes(.toString().length) + clientId + 
                    password.size.toString() + String(password), digest);
        }
    catch (CryptoException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

    public func calculatePi(): BigInt {
    try         {
            return OwlUtil.calculatePi(n, t, digest);
        }
    catch (CryptoException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

}