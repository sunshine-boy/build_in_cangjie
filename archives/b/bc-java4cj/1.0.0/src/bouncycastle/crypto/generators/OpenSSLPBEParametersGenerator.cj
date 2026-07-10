// OpenSSLPBEParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.OpenSSLPBEParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::util::DigestFactory

class OpenSSLPBEParametersGenerator {

    public func init(password: Array<Int8>, salt: Array<Int8>) {
    super.init(password, salt, 1)
    }

    public func generateDerivedKey(bytesNeeded: Int64): Array<Int8> {
    let buf: Array<Int8> = Array<Int8>(digest.getDigestSize())
    let key: Array<Int8> = Array<Int8>(bytesNeeded)
    let offset: Int64 = 0
    while ()        {
            digest.update(password, 0, password.size)) {
        digest.doFinal(buf, 0)
        let len: Int64 = (if((bytesNeeded > buf.size)) { buf.size } else { bytesNeeded })
        Array::copyOf(buf,  len)
        offset += len
        // check if we need any more
        need any more            bytesNeeded -= len
        if (bytesNeeded == 0) {
            break
        }
        // do another round
        another round            digest.reset()
        digest.update(buf, 0, buf.size)
        digest.update(salt, 0, salt.size
    }
    return key
    }

    public func generateDerivedParameters(keySize: Int64): CipherParameters {
    keySize = keySize / 8
    let dKey: Array<Int8> = generateDerivedKey(keySize)
    return KeyParameter(dKey, 0, keySize)
    }

    public func generateDerivedMacParameters(keySize: Int64): CipherParameters {
    return generateDerivedParameters(keySize)
    }

}