// SNTRUPrimeKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMExtractor
// 模块: bouncycastle::pqc::crypto::ntruprime

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::util::Arrays

class SNTRUPrimeKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    if (encapsulation.size != getEncapsulationLength())        {
            throw new IllegalArgumentException("encapsulation wrong length") {
    }
    let params: SNTRUPrimeParameters = privateKey.getParameters()
    let p: Int64 = params.getP()
    let q: Int64 = params.getQ()
    let w: Int64 = params.getW()
    let roundedPolynomialBytes: Int64 = params.getRoundedPolynomialBytes()
    // * Decode(f)
    // byte[] f = new byte[p];
    Utils.getDecodedSmallPolynomial(f, privateKey.getF(), p)
    // * Decode(ginv)
    // byte[] ginv = new byte[p];
    Utils.getDecodedSmallPolynomial(ginv, privateKey.getGinv(), p)
    // * c = Decode(ct)
    // short[] c = new short[p];
    Utils.getRoundedDecodedPolynomial(c, encapsulation, p, q)
    // *  Generate 3cf
    // short[] cf = new short[p];
    Utils.multiplicationInRQ(cf, c, f, p, q)
    let cf3: Array<Int16> = Array<Int16>(p)
    Utils.scalarMultiplicationInRQ(cf3, cf, 3, q)
    // * Transform 3cf from RQ to R3
    // byte[] e = new byte[p];
    Utils.transformRQToR3(e, cf3)
    // * ev = e.ginv in R3
    // byte[] ev = new byte[p];
    Utils.multiplicationInR3(ev, e, ginv, p)
    // * Check if ev in R3 can be lifted to small polynomial with weight w
    // byte[] r = new byte[p];
    Utils.checkForSmallPolynomial(r, ev, p, w)
    // * encR = Encode(r)
    // byte[] encR = new byte[(p + 3) / 4];
    Utils.getEncodedSmallPolynomial(encR, r, p)
    // * h = Decode(pk)
    // short[] h = new short[p];
    Utils.getDecodedPolynomial(h, privateKey.getPk(), p, q)
    // * cnew = Round(hr)
    // short[] hr = new short[p];
    Utils.multiplicationInRQ(hr, h, r, p, q)
    let cnew: Array<Int16> = Array<Int16>(p)
    Utils.roundPolynomial(cnew, hr)
    // * C = Encode(cnew)
    // byte[] C = new byte[roundedPolynomialBytes];
    Utils.getRoundedEncodedPolynomial(C, cnew, p, q)
    // * hc = SHA-512(2 | SHA-512(3|encR)[0:32] | cache[0:32])
    // byte[] innerHCPrefix = {3}
    let innerHCHash: Array<Int8> = Utils.getHashWithPrefix(innerHCPrefix, encR)
    let hcInput: Array<Int8> = Array<Int8>((innerHCHash.size / 2) + privateKey.getHash().length)
    Array::copyOf(innerHCHash,  innerHCHash.size / 2)
    Array::copyOf(privateKey.getHash(),  privateKey.getHash().length)
    let hcPrefix: Array<Int8> = {2}
    let hc: Array<Int8> = Utils.getHashWithPrefix(hcPrefix, hcInput)
    // * ct = C | hc[0:32]
    // byte[] ct = new byte[C.length + (hc.length / 2)];
    Array::copyOf(C,  C.size)
    Array::copyOf(hc,  hc.size / 2)
    // * Match Ciphertext ct with input encapsulation
         * Update encR accordingly
    // int mask = (Arrays.constantTimeAreEqual(encapsulation, ct)) ? 0 : -1;
    // * Update encR with Ciphertext diff mask
    // Utils.updateDiffMask(encR, privateKey.getRho(), mask);
    // * ss = SHA-512((mask + 1) | SHA-512(3|encR)[0:32] | ct)[0:32]
    // byte[] innerSSPrefix = {3}
    let innerSSHash: Array<Int8> = Utils.getHashWithPrefix(innerSSPrefix, encR)
    let ssInput: Array<Int8> = Array<Int8>((innerSSHash.size / 2) + ct.size)
    Array::copyOf(innerSSHash,  innerSSHash.size / 2)
    Array::copyOf(ct,  ct.size)
    let ssPrefix: Array<Int8> = {(byte)(mask + 1)}
    let ssHash: Array<Int8> = Utils.getHashWithPrefix(ssPrefix, ssInput)
    return Arrays.copyOfRange(ssHash, 0, params.getSessionKeySize() / 8)
    }

    public func getEncapsulationLength(): Int64 {
    return privateKey.getParameters().getRoundedPolynomialBytes() + 32
    }

}