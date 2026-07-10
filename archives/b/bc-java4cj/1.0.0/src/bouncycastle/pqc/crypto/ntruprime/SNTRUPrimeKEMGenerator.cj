// SNTRUPrimeKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::util::Arrays
use std::security

class SNTRUPrimeKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let publicKey: SNTRUPrimePublicKeyParameters = (recipientKey as SNTRUPrimePublicKeyParameters)
    let params: SNTRUPrimeParameters = publicKey.getParameters()
    let p: Int64 = params.getP()
    let q: Int64 = params.getQ()
    let w: Int64 = params.getW()
    let roundedPolynomialBytes: Int64 = params.getRoundedPolynomialBytes()
    // * cache = SHA-512(4|pk)
    // byte[] cachePrefix = {4}
    let cache: Array<Int8> = Utils.getHashWithPrefix(cachePrefix, publicKey.getEncoded())
    // * Generate Random Short Polynomial r
         * encR = Encode(r)
    // byte[] r = new byte[p];
    Utils.getRandomShortPolynomial(random, r, p, w)
    let encR: Array<Int8> = Array<Int8>((p + 3) / 4)
    Utils.getEncodedSmallPolynomial(encR, r, p)
    // * h = Decode(pk)
    // short[] h = new short[p];
    Utils.getDecodedPolynomial(h, publicKey.getEncH(), p, q)
    // * c = Round(hr)
    // short[] hr = new short[p];
    Utils.multiplicationInRQ(hr, h, r, p, q)
    let c: Array<Int16> = Array<Int16>(p)
    Utils.roundPolynomial(c, hr)
    // * C = Encode(c)
    // byte[] C = new byte[roundedPolynomialBytes];
    Utils.getRoundedEncodedPolynomial(C, c, p, q)
    // * hc = SHA-512(2 | SHA-512(3|encR)[0:32] | cache[0:32])
    // byte[] innerHCPrefix = {3}
    let innerHCHash: Array<Int8> = Utils.getHashWithPrefix(innerHCPrefix, encR)
    let hcInput: Array<Int8> = Array<Int8>((innerHCHash.size / 2) + (cache.size / 2))
    Array::copyOf(innerHCHash,  innerHCHash.size / 2)
    Array::copyOf(cache,  cache.size / 2)
    let hcPrefix: Array<Int8> = {2}
    let hc: Array<Int8> = Utils.getHashWithPrefix(hcPrefix, hcInput)
    // * ct = C | hc[0:32]
    // byte[] ct = new byte[C.length + (hc.length / 2)];
    Array::copyOf(C,  C.size)
    Array::copyOf(hc,  hc.size / 2)
    // * ss = SHA-512(1 | SHA-512(3|encR)[0:32] | ct)[0:32]
    // byte[] innerSSPrefix = {3}
    let innerSSHash: Array<Int8> = Utils.getHashWithPrefix(innerSSPrefix, encR)
    let ssInput: Array<Int8> = Array<Int8>((innerSSHash.size / 2) + ct.size)
    Array::copyOf(innerSSHash,  innerSSHash.size / 2)
    Array::copyOf(ct,  ct.size)
    let ssPrefix: Array<Int8> = {1}
    let ssHash: Array<Int8> = Utils.getHashWithPrefix(ssPrefix, ssInput)
    let ss: Array<Int8> = Arrays.copyOfRange(ssHash, 0, params.getSessionKeySize() / 8)
    return SecretWithEncapsulationImpl(ss, ct)
    }

}