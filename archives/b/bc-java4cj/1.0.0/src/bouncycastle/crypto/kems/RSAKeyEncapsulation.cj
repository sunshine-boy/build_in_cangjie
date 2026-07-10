// RSAKeyEncapsulation.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.RSAKeyEncapsulation
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::KeyEncapsulation
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::Arrays
use std::security

class RSAKeyEncapsulation {

    public func init(key: CipherParameters) {
    if (!(key instanceof RSAKeyParameters))        {
            throw new IllegalArgumentException("RSA key required") {
    }
    this.key = (RSAKeyParameters)key
    (if(CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSAKem",            ConstraintUtils.bitsOfSecurityFor(this.key.getModulus()), key, this.key.isPrivate()) { CryptoServicePurpose.DECRYPTION } else { CryptoServicePurpose.ENCRYPTION)) })
    }

    public func encrypt(out: Array<Int8>, outOff: Int64, keyLen: Int64): CipherParameters {
    if (key.isPrivate())        {
            throw new IllegalArgumentException("Public key required for encryption") {
    }
    let kemGen: RSAKEMGenerator = RSAKEMGenerator(keyLen, kdf, rnd)
    let secEnc: SecretWithEncapsulation = kemGen.generateEncapsulated(key)
    let encLen: Array<Int8> = secEnc.getEncapsulation()
    Array::copyOf(encLen,  encLen.size)
    return new KeyParameter(secEnc.getSecret())
    }

    public func decrypt(in: Array<Int8>, inOff: Int64, inLen: Int64, keyLen: Int64): CipherParameters {
    if (!key.isPrivate())        {
            throw new IllegalArgumentException("Private key required for decryption") {
    }
    let kemGen: RSAKEMExtractor = RSAKEMExtractor(key, keyLen, kdf)
    let secEnc: Array<Int8> = kemGen.extractSecret(Arrays.copyOfRange(in, inOff, inOff + inLen))
    return KeyParameter(secEnc)
    }

}