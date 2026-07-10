// PBKDF2Spi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.kdf.pbkdf2.PBKDF2Spi
// 模块: bouncycastle::jcajce::provider::kdf::pbkdf2

use bouncycastle::crypto::Digest
use bouncycastle::crypto::PasswordConverter
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use javax::crypto::KDFParameters
use javax::crypto::KDFSpi
use javax::crypto::SecretKey
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::SecretKeySpec
use std::security

class PBKDF2Spi {

    public func engineGetParameters(): KDFParameters {
    return null
    }

    public func engineDeriveKey(alg: String, derivationSpec: AlgorithmParameterSpec): SecretKey {
    let derivedKey: Array<Int8> = engineDeriveData(derivationSpec)
    return SecretKeySpec(derivedKey, alg)
    }

    public func engineDeriveData(derivationSpec: AlgorithmParameterSpec): Array<Int8> {
    if (!(derivationSpec instanceof PBEKeySpec spec))        {
            throw new InvalidAlgorithmParameterException("Invalid AlgorithmParameterSpec provided") {
    }
    let password: Array<Rune> = spec.getPassword()
    let salt: Array<Int8> = spec.getSalt()
    let iterCount: Int64 = spec.getIterationCount()
    let keyLen: Int64 = spec.getKeyLength()
    if (password == null || salt == null)        {
            throw new InvalidAlgorithmParameterException("Password and salt cannot be null") {
    }
    generator.init(pwdConverter.convert(password), salt, iterCount)
    let params: KeyParameter = (generator.generateDerivedParameters(keyLen) as KeyParameter)
    let derivedData: Array<Int8> = params.getKey()
    password.fill((char) 0)
    return derivedData
    }

    static public func requireNull(kdfParameters: KDFParameters, message: String): KDFParameters {
    if (kdfParameters != null)        {
            throw new InvalidAlgorithmParameterException(message) {
    }
    return null
    }

}