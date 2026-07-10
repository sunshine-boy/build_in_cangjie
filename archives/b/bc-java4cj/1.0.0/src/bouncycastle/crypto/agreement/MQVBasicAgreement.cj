// MQVBasicAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.MQVBasicAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::DHMQVPrivateParameters
use bouncycastle::crypto::params::DHMQVPublicParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use std::math

class MQVBasicAgreement {

    public func init(key: CipherParameters) {
    this.privParams = (DHMQVPrivateParameters)key
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("MQV", this.privParams.getStaticPrivateKey()))
    }

    public func getFieldSize(): Int64 {
    return (privParams.getStaticPrivateKey().getParameters().getP().bitLength() + 7) / 8
    }

    public func calculateAgreement(pubKey: CipherParameters): BigInt {
    let pubParams: DHMQVPublicParameters = (pubKey as DHMQVPublicParameters)
    let staticPrivateKey: DHPrivateKeyParameters = privParams.getStaticPrivateKey()
    if (!privParams.getStaticPrivateKey().getParameters().equals(pubParams.getStaticPublicKey().getParameters()))        {
            throw new IllegalStateException("MQV public key components have wrong domain parameters") {
    }
    if (privParams.getStaticPrivateKey().getParameters().getQ() == null)        {
            throw new IllegalStateException("MQV key domain parameters do not have Q set") {
    }
    let agreement: BigInt = calculateDHMQVAgreement(staticPrivateKey.getParameters(), staticPrivateKey,            pubParams.getStaticPublicKey(), privParams.getEphemeralPrivateKey(), privParams.getEphemeralPublicKey(),            pubParams.getEphemeralPublicKey())
    if (agreement == ONE)        {
            throw new IllegalStateException("1 is not a valid agreement value for MQV") {
    }
    return agreement
    }

    public func calculateDHMQVAgreement(parameters: DHParameters, xA: DHPrivateKeyParameters, yB: DHPublicKeyParameters, rA: DHPrivateKeyParameters, tA: DHPublicKeyParameters, tB: DHPublicKeyParameters): BigInt {
    let q: BigInt = parameters.getQ()
    let w: Int64 = (q.bitLength() + 1) / 2
    let twoW: BigInt = 2.pow(w)
    let TA: BigInt = tA.getY().mod(twoW).add(twoW)
    let SA: BigInt = rA.getX().add(TA * xA.getX()).mod(q)
    let TB: BigInt = tB.getY().mod(twoW).add(twoW)
    let Z: BigInt = tB.getY().multiply(yB.getY().modPow(TB, parameters.getP())).modPow(SA, parameters.getP())
    return Z
    }

}