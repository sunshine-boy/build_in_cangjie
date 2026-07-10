// DHBasicAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.DHBasicAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use std::math

class DHBasicAgreement {

    public func init(param: CipherParameters) {
    var kParam: AsymmetricKeyParameter
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom rParam = (ParametersWithRandom)param;
            kParam = (AsymmetricKeyParameter)rParam.getParameters() {
    }
    else        {
            kParam = (AsymmetricKeyParameter)param;
        }
    if (!(kParam instanceof DHPrivateKeyParameters))        {
            throw new IllegalArgumentException("DHEngine expects DHPrivateKeyParameters") {
    }
    this.key = (DHPrivateKeyParameters)kParam
    this.dhParams = key.getParameters()
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("DHB", key))
    }

    public func getFieldSize(): Int64 {
    return (key.getParameters().getP().bitLength() + 7) / 8
    }

    public func calculateAgreement(pubKey: CipherParameters): BigInt {
    let pub: DHPublicKeyParameters = (pubKey as DHPublicKeyParameters)
    if (!pub.getParameters().equals(dhParams))        {
            throw new IllegalArgumentException("Diffie-Hellman public key has wrong parameters.") {
    }
    let p: BigInt = dhParams.getP()
    let peerY: BigInt = pub.getY()
    if (peerY == null || peerY.compareTo(ONE) <= 0 || peerY.compareTo(p - ONE) >= 0)        {
            throw new IllegalArgumentException("Diffie-Hellman public key is weak") {
    }
    let result: BigInt = peerY.modPow(key.getX(), p)
    if (result == ONE)        {
            throw new IllegalStateException("Shared key can't be 1") {
    }
    return result
    }

}