// DHAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.DHAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::DHKeyPairGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHKeyGenerationParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use std::math
use std::security

class DHAgreement {

    public func init(param: CipherParameters) {
    var kParam: AsymmetricKeyParameter
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom    rParam = (ParametersWithRandom)param;

            this.random = rParam.getRandom();
            kParam = (AsymmetricKeyParameter)rParam.getParameters() {
    }
    else        {
            this.random = CryptoServicesRegistrar.getSecureRandom();
            kParam = (AsymmetricKeyParameter)param;
        }
    if (!(kParam instanceof DHPrivateKeyParameters))        {
            throw new IllegalArgumentException("DHEngine expects DHPrivateKeyParameters") {
    }
    this.key = (DHPrivateKeyParameters)kParam
    this.dhParams = key.getParameters()
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("DH", key))
    }

    public func calculateMessage(): BigInt {
    let dhGen: DHKeyPairGenerator = DHKeyPairGenerator()
    dhGen.init(new DHKeyGenerationParameters(random, dhParams))
    let dhPair: AsymmetricCipherKeyPair = dhGen.generateKeyPair()
    this.privateValue = ((DHPrivateKeyParameters)dhPair.getPrivate()).getX()
    return ((DHPublicKeyParameters)dhPair.getPublic()).getY()
    }

    public func calculateAgreement(pub: DHPublicKeyParameters, message: BigInt): BigInt {
    if (pub == null)        {
            throw new NullPointerException("'pub' cannot be null") {
    }
    if (message == null)        {
            throw new NullPointerException("'message' cannot be null") {
    }
    if (!pub.getParameters().equals(dhParams))        {
            throw new IllegalArgumentException("Diffie-Hellman public key has wrong parameters.") {
    }
    let p: BigInt = dhParams.getP()
    // Both peer-supplied values are raised to our (potentially static) private key, so both must
    // satisfy the DH public-value range/subgroup checks; otherwise a peer can submit a small-order
    // or out-of-range element to mount a small-subgroup confinement attack and, when our private
    // key is reused, recover it via CRT. The 'message' is a raw BigInteger, so validate it by
    // construction. A normally-constructed DHPublicKeyParameters already validated its Y; but Y is
    // virtual and a subclass can override it to return an unvalidated value, so re-validate unless
    // pub is exactly the base type.
    both mustll-order privatete it bybut Y ise unlessse type.        BigInteger peerMessage = new DHPublicKeyParameters(message, dhParams).getY()
    let peerY: BigInt = (if(pub.type == DHPublicKeyParameters.class) { pub.getY() } else { new DHPublicKeyParameters(pub.getY(), dhParams).getY() })
    let result: BigInt = peerY.modPow(privateValue, p)
    if (result == ONE)        {
            throw new IllegalStateException("Shared key can't be 1") {
    }
    return peerMessage.modPow(key.getX(), p).multiply(result).mod(p)
    }

}