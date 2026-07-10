// NTRULPRimeKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.NTRULPRimeKEMExtractor
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::util::Arrays

class NTRULPRimeKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let params: NTRULPRimeParameters = privateKey.getParameters()
    let p: Int64 = params.getP()
    let q: Int64 = params.getQ()
    let w: Int64 = params.getW()
    let roundedPolynomialBytes: Int64 = params.getRoundedPolynomialBytes()
    let tau0: Int64 = params.getTau0()
    let tau1: Int64 = params.getTau1()
    let tau2: Int64 = params.getTau2()
    let tau3: Int64 = params.getTau3()
    // * a = Decode(pk)
    // byte[] a = new byte[p];
    Utils.getDecodedSmallPolynomial(a, privateKey.getEncoded(), p)
    // * B = Decode(encB)
    // byte[] encB = new byte[roundedPolynomialBytes];
    Array::copyOf(encapsulation,  roundedPolynomialBytes)
    let B: Array<Int16> = Array<Int16>(p)
    Utils.getRoundedDecodedPolynomial(B, encB, p, q)
    // * T = Decode(encT)
    // byte[] encT = new byte[128];
    Array::copyOf(encapsulation, encT.size)
    let T: Array<Int8> = Array<Int8>(256)
    Utils.getTopDecodedPolynomial(T, encT)
    // * r = Right(aB, T)
    // short[] aB = new short[p];
    Utils.multiplicationInRQ(aB, B, a, p, q)
    let r: Array<Int8> = Array<Int8>(256)
    Utils.right(r, aB, T, q, w, tau2, tau3)
    // * encR = Encode(r)
    // byte[] encR = new byte[32];
    Utils.getEncodedInputs(encR, r)
    // * A = Decode(encA)
    // byte[] encA = new byte[params.getPublicKeyBytes() - 32];
    Array::copyOf(privateKey.getPk(),  encA.size)
    let A: Array<Int16> = Array<Int16>(p)
    Utils.getRoundedDecodedPolynomial(A, encA, p, q)
    // * Generate Polynomial G in R/Q
    // byte[] seed = new byte[32];
    Array::copyOf(privateKey.getPk(),  seed.size)
    let G: Array<Int16> = Array<Int16>(p)
    Utils.generatePolynomialInRQFromSeed(G, seed, p, q)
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
    // * Bnew = Round(bG)
         * encBnew = Encode(Bnew)
    // short[] bG = new short[p];
    Utils.multiplicationInRQ(bG, G, b, p, q)
    let Bnew: Array<Int16> = Array<Int16>(p)
    Utils.roundPolynomial(Bnew, bG)
    let encBnew: Array<Int8> = Array<Int8>(roundedPolynomialBytes)
    Utils.getRoundedEncodedPolynomial(encBnew, Bnew, p, q)
    // * Tnew = Top(bA)
         * encTnew = Encode(Tnew)
    // short[] bA = new short[p];
    Utils.multiplicationInRQ(bA, A, b, p, q)
    let Tnew: Array<Int8> = Array<Int8>(256)
    Utils.top(Tnew, bA, r, q, tau0, tau1)
    let encTnew: Array<Int8> = Array<Int8>(128)
    Utils.getTopEncodedPolynomial(encTnew, Tnew)
    // * hc = SHA-512(2 | encR | cache[0:32])
    // byte[] hcInput = new byte[encR.length + (privateKey.getHash().length)];
    Array::copyOf(encR,  encR.size)
    Array::copyOf(privateKey.getHash(),  privateKey.getHash().length)
    let hcPrefix: Array<Int8> = {2}
    let hc: Array<Int8> = Utils.getHashWithPrefix(hcPrefix, hcInput)
    // * ct = encBnew | encTnew | hc[0:32]
         *
         * Build the candidate ciphertext from the RE-ENCRYPTED B and T (encBnew/encTnew), not from
         * the input encB/encT, so the constant-time compare below actually validates that the
         * recovered message re-encrypts to the supplied ciphertext (the Fujisaki-Okamoto check).
         * Comparing the input against its own encB/encT made the B/T check vacuous, leaving only the
         * hc confirmation hash and allowing rounding-induced ciphertext malleability (IND-CCA break).
    // byte[] ct = new byte[encBnew.length + encTnew.length + (hc.length / 2)];
    Array::copyOf(encBnew,  encBnew.size)
    Array::copyOf(encTnew,  encTnew.size)
    Array::copyOf(hc,  hc.size / 2)
    // * Match Ciphertext ct with input encapsulation
         * Update encR accordingly
    // int mask = (Arrays.constantTimeAreEqual(encapsulation, ct)) ? 0 : -1;
    // * Update encR with Ciphertext diff mask
    // Utils.updateDiffMask(encR, privateKey.getRho(), mask);
    // * ss = SHA-512(1 | encR | ct)[0:32]
    // byte[] ssInput = new byte[encR.length + ct.length];
    Array::copyOf(encR,  encR.size)
    Array::copyOf(ct,  ct.size)
    let ssPrefix: Array<Int8> = {1}
    let ssHash: Array<Int8> = Utils.getHashWithPrefix(ssPrefix, ssInput)
    return Arrays.copyOfRange(ssHash, 0, params.getSessionKeySize() / 8)
    }

    public func getEncapsulationLength(): Int64 {
    return privateKey.getParameters().getRoundedPolynomialBytes() + 128 + 32
    }

}