// NTRULPRimeKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.NTRULPRimeKEMGenerator
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::util::Arrays
use std::security

class NTRULPRimeKEMGenerator {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let publicKey: NTRULPRimePublicKeyParameters = (recipientKey as NTRULPRimePublicKeyParameters)
    let params: NTRULPRimeParameters = publicKey.getParameters()
    let p: Int64 = params.getP()
    let q: Int64 = params.getQ()
    let w: Int64 = params.getW()
    let roundedPolynomialBytes: Int64 = params.getRoundedPolynomialBytes()
    let tau0: Int64 = params.getTau0()
    let tau1: Int64 = params.getTau1()
    // * cache = SHA-512(4|pk)
    // byte[] cachePrefix = {4}
    let cache: Array<Int8> = Utils.getHashWithPrefix(cachePrefix, publicKey.getEncoded())
    // * Generate Random Inputs r
         * encR = Encode(r)
    // byte[] r = new byte[256];
    Utils.getRandomInputs(random, r)
    let encR: Array<Int8> = Array<Int8>(32)
    Utils.getEncodedInputs(encR, r)
    // * A = Decode(encA)
    // short[] A = new short[p];
    Utils.getRoundedDecodedPolynomial(A, publicKey.getRoundEncA(), p, q)
    // * Generate Polynomial G in R/Q
    // short[] G = new short[p];
    Utils.generatePolynomialInRQFromSeed(G, publicKey.getSeed(), p, q)
    // * hs = SHA-512(5|encR)[0:32]
    // byte[] hsPrefix = {5}
    let hsHash: Array<Int8> = Utils.getHashWithPrefix(hsPrefix, encR)
    let hs: Array<Int8> = Arrays.copyOfRange(hsHash, 0, hsHash.size / 2)
    // * L = Expand(hs)
         * Generate short polynomial b from L by sorting
    // int[] L = new int[p];
    Utils.expand(L, hs)
    let b: Array<Int8> = Array<Int8>(p)
    Utils.sortGenerateShortPolynomial(b, L, p, w)
    // * B = Round(bG)
         * encB = Encode(B)
    // short[] bG = new short[p];
    Utils.multiplicationInRQ(bG, G, b, p, q)
    let B: Array<Int16> = Array<Int16>(p)
    Utils.roundPolynomial(B, bG)
    let encB: Array<Int8> = Array<Int8>(roundedPolynomialBytes)
    Utils.getRoundedEncodedPolynomial(encB, B, p, q)
    // * T = Top(bA)
         * encT = Encode(T)
    // short[] bA = new short[p];
    Utils.multiplicationInRQ(bA, A, b, p, q)
    let T: Array<Int8> = Array<Int8>(256)
    Utils.top(T, bA, r, q, tau0, tau1)
    let encT: Array<Int8> = Array<Int8>(128)
    Utils.getTopEncodedPolynomial(encT, T)
    // * hc = SHA-512(2 | encR | cache[0:32])
    // byte[] hcInput = new byte[encR.length + (cache.length / 2)];
    Array::copyOf(encR,  encR.size)
    Array::copyOf(cache,  cache.size / 2)
    let hcPrefix: Array<Int8> = {2}
    let hc: Array<Int8> = Utils.getHashWithPrefix(hcPrefix, hcInput)
    // * ct = encB | encT | hc[0:32]
    // byte[] ct = new byte[encB.length + encT.length + (hc.length / 2)];
    Array::copyOf(encB,  encB.size)
    Array::copyOf(encT,  encT.size)
    Array::copyOf(hc,  hc.size / 2)
    // * ss = SHA-512(1 | encR | ct)[0:32]
    // byte[] ssInput = new byte[encR.length + ct.length];
    Array::copyOf(encR,  encR.size)
    Array::copyOf(ct,  ct.size)
    let ssPrefix: Array<Int8> = {1}
    let ssHash: Array<Int8> = Utils.getHashWithPrefix(ssPrefix, ssInput)
    let ss: Array<Int8> = Arrays.copyOfRange(ssHash, 0, params.getSessionKeySize() / 8)
    return SecretWithEncapsulationImpl(ss, ct)
    }

}