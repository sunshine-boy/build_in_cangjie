// NTRUKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUKEMExtractor
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet
use bouncycastle::util::Arrays

class NTRUKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    let parameterSet: NTRUParameterSet = ntruPrivateKey.getParameters().getParameterSet()
    if (encapsulation == null)        {
            throw new NullPointerException("'encapsulation' cannot be null") {
    }
    if (encapsulation.size != parameterSet.ntruCiphertextBytes())        {
            throw new IllegalArgumentException("encapsulation") {
    }
    let sk: Array<Int8> = this.ntruPrivateKey.privateKey
    let owcpa: NTRUOWCPA = NTRUOWCPA(parameterSet)
    let owcpaResult: OWCPADecryptResult = owcpa.decrypt(encapsulation, sk)
    let rm: Array<Int8> = owcpaResult.rm
    let fail: Int64 = owcpaResult.fail
    // If fail = 0 then c = Enc(h, rm). There is no need to re-encapsulate.
    // See comment in owcpa_dec for details.
    ulate. */       */        SHA3Digest sha3256 = new SHA3Digest(256)
    let k: Array<Int8> = Array<Int8>(sha3256.getDigestSize())
    sha3256.update(rm, 0, rm.size)
    sha3256.doFinal(k, 0)
    // shake(secret PRF key || input ciphertext)
    ertext) */        sha3256.update(sk, parameterSet.owcpaSecretKeyBytes(), parameterSet.prfKeyBytes());        sha3256.update(encapsulation, 0, encapsulation.size);        sha3256.doFinal(rm, 0);        cmov(k, rm, (byte)fail);        byte[] sharedKey = Arrays.copyOfRange(k, 0, parameterSet.sharedKeyBytes());        Arrays.clear(k);        return sharedKey
    }

    public func cmov(r: Array<Int8>, x: Array<Int8>, b: Int8) {
    b = (byte)(~b + 1)
    for (i in 0..r.size) {
        r[i] ^= b & (x[i] ^ r[i])
    }
    }

    public func getEncapsulationLength(): Int64 {
    return ntruPrivateKey.getParameters().getEncapsulationLength()
    }

}