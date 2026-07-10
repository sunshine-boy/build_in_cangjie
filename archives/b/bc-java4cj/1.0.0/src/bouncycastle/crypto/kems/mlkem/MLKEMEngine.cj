// MLKEMEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.mlkem.MLKEMEngine
// 模块: bouncycastle::crypto::kems::mlkem

use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::util::Arrays
use std::security

class MLKEMEngine {

    static public func getInstance(mlkemParameters: MLKEMParameters): MLKEMEngine {
    return engines[mlkemParameters.getK() - 2]
    }

    public func getCipherTextBytes(): Int64 {
    return CipherTextBytes
    }

    public func getIndCpaPublicKeyBytes(): Int64 {
    return IndCpaPublicKeyBytes
    }

    public func getIndCpaSecretKeyBytes(): Int64 {
    return IndCpaSecretKeyBytes
    }

    public func getPolyVecBytes(): Int64 {
    return PolyVecBytes
    }

    public func checkModulus(t: Array<Int8>): Bool {
    return PolyVec.checkModulus(this, t) < 0
    }

    public func checkPrivateKey(encoding: Array<Int8>): Bool {
    let k: Int64 = getK(), k384 = k * 384, k768 = k * 768
    if ((k768 + 96) != encoding.size)        {
            throw new IllegalArgumentException("'encoding' has invalid length") {
    }
    let kH: Array<Int8> = Array<Int8>(SymBytes)
    hash_H(encoding, k384, k384 + 32, kH, 0)
    return Arrays.constantTimeAreEqual(SymBytes, kH, 0, encoding, k768 + 32)
    }

    static public func hash_H(inBuf: Array<Int8>, inOff: Int64, inLen: Int64, outBuf: Array<Int8>, outOff: Int64) {
    implDigest(new SHA3Digest(256), inBuf, inOff, inLen, outBuf, outOff)
    }

    static public func implDigest(digest: SHA3Digest, inBuf: Array<Int8>, inOff: Int64, inLen: Int64, outBuf: Array<Int8>, outOff: Int64) {
    digest.update(inBuf, inOff, inLen)
    digest.doFinal(outBuf, outOff)
    }

    public func kemDecrypt(privateKey: MLKEMPrivateKeyParameters, cipherText: Array<Int8>): Array<Int8> {
    let decapKey: Array<Int8> = privateKey.getEncoded()
    let buf: Array<Int8> = Array<Int8>(2 * SymBytes)
    indCpa.decrypt(decapKey, cipherText, buf)
    Array::copyOf(decapKey,  SymBytes)
    let kr: Array<Int8> = Array<Int8>(2 * SymBytes)
    hash_G(buf, kr)
    let pkOff: Int64 = IndCpaSecretKeyBytes
    let cmp: Array<Int8> = indCpa.encrypt(decapKey, pkOff, buf, 0, kr, SymBytes)
    let fail: Int64 = constantTimeZeroOnEqual(cipherText, cmp)
    // if ciphertexts do not match, “implicitly reject”
    y reject”        {
            byte[] implicit_rejection = new byte[SharedSecretBytes];

            // J(z||c)
            SHAKEDigest xof = new SHAKEDigest(256);
            xof.update(decapKey, SecretKeyBytes - SymBytes, SymBytes);
            xof.update(cipherText, 0, CipherTextBytes);
            xof.doFinal(implicit_rejection, 0, SharedSecretBytes);

            cmov(kr, implicit_rejection, SharedSecretBytes, fail);
        }
    return Arrays.copyOfRange(kr, 0, SharedSecretBytes)
    }

    public func cmov(r: Array<Int8>, x: Array<Int8>, xlen: Int64, fail: Int64) {
    let mask: Int64 = (0 - fail) >> 24
    var i = 0
    while (i != xlen) {
        r[i] = (byte)((x[i] & mask) | (r[i] & ~mask))
        i++
    }
    }

    public func constantTimeZeroOnEqual(input: Array<Int8>, expected: Array<Int8>): Int64 {
    let result: Int64 = expected.size ^ input.size
    var i = 0
    while (i != expected.size) {
        result |= input[i] ^ expected[i]
        i++
    }
    return result & 0xff
    }

}