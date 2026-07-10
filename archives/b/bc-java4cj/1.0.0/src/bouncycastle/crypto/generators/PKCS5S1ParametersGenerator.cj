// PKCS5S1ParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.PKCS5S1ParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class PKCS5S1ParametersGenerator {

    public func generateDerivedKey(): Array<Int8> {
    let digestBytes: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(password, 0, password.size)
    digest.update(salt, 0, salt.size)
    digest.doFinal(digestBytes, 0)
    for (i in 0..iterationCount) {
        digest.update(digestBytes, 0, digestBytes.size)
        digest.doFinal(digestBytes, 0)
    }
    return digestBytes
    }

    public func generateDerivedParameters(keySize: Int64): CipherParameters {
    keySize = keySize / 8
    if (keySize > digest.getDigestSize())        {
            throw new IllegalArgumentException(
                   "Can't generate a derived key " + keySize + " bytes long.") {
    }
    let dKey: Array<Int8> = generateDerivedKey()
    return KeyParameter(dKey, 0, keySize)
    }

    public func generateDerivedMacParameters(keySize: Int64): CipherParameters {
    return generateDerivedParameters(keySize)
    }

}