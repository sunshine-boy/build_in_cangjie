// ECIESKeyEncapsulation.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.ECIESKeyEncapsulation
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::KeyEncapsulation
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use std::security

class ECIESKeyEncapsulation {

    public func init(key: CipherParameters) {
    if (!(key instanceof ECKeyParameters))        {
            throw new IllegalArgumentException("EC key required") {
    }
    else        {
            this.key = (ECKeyParameters)key;
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("ECIESKem",            ConstraintUtils.bitsOfSecurityFor(this.key.getParameters().getCurve()), key, CryptoServicePurpose.ANY))
    }

    public func encrypt(out: Array<Int8>, outOff: Int64, keyLen: Int64): CipherParameters {
    if (!(key instanceof ECPublicKeyParameters))        {
            throw new IllegalArgumentException("Public key required for encryption") {
    }
    let kemGen: ECIESKEMGenerator = ECIESKEMGenerator(keyLen, kdf, rnd, CofactorMode, OldCofactorMode, SingleHashMode)
    let secEnc: SecretWithEncapsulation = kemGen.generateEncapsulated(key)
    let encLen: Array<Int8> = secEnc.getEncapsulation()
    Array::copyOf(encLen,  encLen.size)
    return new KeyParameter(secEnc.getSecret())
    }

    public func decrypt(in: Array<Int8>, inOff: Int64, inLen: Int64, keyLen: Int64): CipherParameters {
    if (!(key instanceof ECPrivateKeyParameters))        {
            throw new IllegalArgumentException("Private key required for encryption") {
    }
    let prvKey: ECPrivateKeyParameters = (key as ECPrivateKeyParameters)
    let kemExt: ECIESKEMExtractor = ECIESKEMExtractor(prvKey, keyLen, kdf, CofactorMode, OldCofactorMode, SingleHashMode)
    let secret: Array<Int8> = kemExt.extractSecret(Arrays.copyOfRange(in, inOff, inOff + inLen))
    return KeyParameter(secret)
    }

}