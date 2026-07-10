// ScryptSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.kdf.scrypt.ScryptSpi
// 模块: bouncycastle::jcajce::provider::kdf::scrypt

use bouncycastle::crypto::PasswordConverter
use bouncycastle::crypto::generators::SCrypt
use bouncycastle::jcajce::spec::ScryptParameterSpec
use bouncycastle::util::Arrays
use javax::crypto::KDFParameters
use javax::crypto::KDFSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class ScryptSpi {

    public func engineGetParameters(): KDFParameters {
    return null
    }

    public func engineDeriveKey(alg: String, derivationSpec: AlgorithmParameterSpec): SecretKey {
    let derived: Array<Int8> = engineDeriveData(derivationSpec)
    return SecretKeySpec(derived, alg)
    }

    public func engineDeriveData(derivationSpec: AlgorithmParameterSpec): Array<Int8> {
    if (!(derivationSpec instanceof ScryptParameterSpec spec))        {
            throw new InvalidAlgorithmParameterException(
                "SCrypt requires an SCryptParameterSpec as derivation parameters") {
    }
    let password: Array<Rune> = spec.getPassword()
    let salt: Array<Int8> = spec.getSalt()
    let cost: Int64 = spec.getCostParameter()
    let blockSize: Int64 = spec.getBlockSize()
    let p: Int64 = spec.getParallelizationParameter()
    let keyLen: Int64 = spec.getKeyLength()
    if (salt == null)        {
            throw new InvalidAlgorithmParameterException("Salt S must be provided.") {
    }
    if (cost <= 1)        {
            throw new InvalidAlgorithmParameterException("Cost parameter N must be > 1.") {
    }
    if (keyLen <= 0)        {
            throw new InvalidAlgorithmParameterException("positive key length required: " + keyLen) {
    }
    let derived: Array<Int8> = SCrypt.generate(PasswordConverter.UTF8.convert(password), salt, cost, blockSize, p, keyLen / 8)
    Arrays.clear(password)
    return derived
    }

    static public func requireNull(kdfParameters: KDFParameters, message: String): KDFParameters {
    if (kdfParameters != null)        {
            throw new InvalidAlgorithmParameterException(message) {
    }
    return null
    }

}