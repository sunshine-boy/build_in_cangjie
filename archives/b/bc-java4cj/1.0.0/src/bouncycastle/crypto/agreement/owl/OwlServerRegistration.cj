// OwlServerRegistration.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlServerRegistration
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

    public func getRegistrationState(): Bool {
    return this.registrationState
    }

    public func registerUseronServer(userLoginRegistrationReceived: OwlInitialRegistration): OwlFinishRegistration {
    if (this.registrationState)        {
            throw new IllegalStateException("Server has already registrered this payload, by "+ serverId) {
    }
    let x3: BigInt = OwlUtil.generateX1(n, random)
    let gx3: ECPoint = OwlUtil.calculateGx(g, x3)
    let knowledgeProofForX3: ECSchnorrZKP = OwlUtil.calculateZeroknowledgeProof(g, n, x3, gx3, digest, serverId, random)
    let clientId: String = userLoginRegistrationReceived.getClientId()
    let pi: BigInt = userLoginRegistrationReceived.getPi()
    let gt: ECPoint = userLoginRegistrationReceived.getGt()
    OwlUtil.validateParticipantIdsDiffer(clientId, serverId)
    if (pi.compareTo(BigInteger.ONE) == -1 || pi.compareTo(n - BigInteger.ONE) == 1)        {
            throw new CryptoException("pi is not in the range of [1, n-1]. for " + serverId) {
    }
    OwlUtil.validatePublicKey(gt, ecCurve, q, h)
    this.registrationState = REGISTRATION_CALLED
    return OwlFinishRegistration(clientId, knowledgeProofForX3, gx3, pi, gt)
    }

}