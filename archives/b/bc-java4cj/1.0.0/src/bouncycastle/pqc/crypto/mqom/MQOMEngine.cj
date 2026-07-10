// MQOMEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMEngine
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::pqc::crypto::mqom::MQOMParameters
use bouncycastle::util::Arrays

class MQOMEngine {

    static public func getInstance(params: MQOMParameters): MQOMEngine {
    if (params == null)        {
            throw new NullPointerException("params") {
    }
    return MQOMEngine(params)
    }

    public func getParameters(): MQOMParameters {
    return params
    }

    public func keyGen(seedKey: Array<Int8>, sk: Array<Int8>, pk: Array<Int8>) {
    if (seedKey.size != 2 * seedSize)        {
            throw new IllegalArgumentException("seedKey length wrong: expected " + (2 * seedSize)
                + " bytes, got " + seedKey.size) {
    }
    if (sk.size != skSize)        {
            throw new IllegalArgumentException("sk length wrong: expected " + skSize
                + " bytes, got " + sk.size) {
    }
    if (pk.size != pkSize)        {
            throw new IllegalArgumentException("pk length wrong: expected " + pkSize
                + " bytes, got " + pk.size) {
    }
    let xBytes: Array<Int8> = Array<Int8>(params.getByteSizeFieldBase(mqN))
    let mseedEq: Array<Int8> = Array<Int8>(2 * seedSize)
    let xof: SHAKEDigest = sym.newXof()
    sym.xofUpdateTag(xof, 0)
    xof.update(seedKey, 0, 2 * seedSize)
    let combined: Array<Int8> = Array<Int8>(xBytes.size + 2 * seedSize)
    sym.xofSqueeze(xof, combined, 0, combined.size)
    Array::copyOf(combined,  xBytes.size)
    Array::copyOf(combined,  2 * seedSize)
    // Compute y_i = x^T A_i x + b_i^T x (in K) for i = 0..m-1.
    = 0..m-1.        int m = params.getMqM() / params.getMu()
    let aHat: Array<Int8> = Array<Int8>(m * mqN * mqN * extBytesPerElt)
    let bHat: Array<Int8> = Array<Int8>(m * mqN * extBytesPerElt)
    new MQOMExpand(sym).expand(mseedEq, aHat, bHat)
    let yBytes: Int64 = m * extBytesPerElt
    let y: Array<Int8> = Array<Int8>(yBytes)
    let vec: Array<Int8> = Array<Int8>(mqN * extBytesPerElt)
    for (i in 0..m) {
        let matOff: Int64 = i * mqN * mqN * extBytesPerElt
        let bOff: Int64 = i * mqN * extBytesPerElt
        var yi: Int64
        if (extLog2 == 8)            {
                MQOMField.extBaseMatMultTriInf_gf256(params.getBaseFieldLog2(),
                    aHat, matOff, xBytes, 0, vec, 0, mqN);
                yi = MQOMField.baseExtVectMult_baseToGf256(params.getBaseFieldLog2(),
                    xBytes, 0, vec, 0, mqN);
                yi ^= MQOMField.baseExtVectMult_baseToGf256(params.getBaseFieldLog2(),
                    xBytes, 0, bHat, bOff, mqN);
                y[i] = (byte)(yi & 0xFF) {
        }
        else            {
                MQOMField.extBaseMatMultTriInf_gf256to2(params.getBaseFieldLog2(),
                    aHat, matOff, xBytes, 0, vec, 0, mqN);
                yi = MQOMField.baseExtVectMult_baseToGf256to2(params.getBaseFieldLog2(),
                    xBytes, 0, vec, 0, mqN);
                yi ^= MQOMField.baseExtVectMult_baseToGf256to2(params.getBaseFieldLog2(),
                    xBytes, 0, bHat, bOff, mqN);
                MQOMField.gf256to2PutElt(y, 0, i, yi);
            }
    }
    // pk = mseed_eq || y
    d_eq || y        Array::copyOf(mseedEq,  2 * seedSize)
    Array::copyOf(y,  yBytes)
    // sk = pk || x
    = pk || x        Array::copyOf(pk,  pkSize)
    Array::copyOf(xBytes,  xBytes.size)
    }

    public func sign(sk: Array<Int8>, msg: Array<Int8>, salt: Array<Int8>, mseed: Array<Int8>): Array<Int8> {
    if (sk.size != skSize)        {
            throw new IllegalArgumentException("sk length wrong: expected " + skSize
                + " bytes, got " + sk.size) {
    }
    if (salt.size != saltSize)        {
            throw new IllegalArgumentException("salt length wrong: expected " + saltSize
                + " bytes, got " + salt.size) {
    }
    if (mseed.size != seedSize)        {
            throw new IllegalArgumentException("mseed length wrong: expected " + seedSize
                + " bytes, got " + mseed.size) {
    }
    let sig: Array<Int8> = Array<Int8>(sigSize)
    let pos: Int64 = 0
    Array::copyOf(salt,  saltSize)
    pos += saltSize
    let com1Off: Int64 = pos
    pos += digestSize
    let com2Off: Int64 = pos
    pos += digestSize
    let serializedAlpha1Off: Int64 = pos
    let alpha1Block: Int64 = params.getByteSizeFieldBase(eta * params.getMu())
    pos += tau * alpha1Block
    let openingOff: Int64 = pos
    let nonceOff: Int64 = sigSize - 4
    // pk is sk[0..pkSize] — feed sk directly to xof4 below; no separate clone.
    // mseedEq is the public first 2*seedSize bytes of pk, but on the sign
    // side it is read from sk; xPacked IS the secret witness. Both are
    // allocated per call so witness-derived material does not linger.
    te clone.the signBoth are linger.        byte[] mseedEq = new byte[2 * seedSize]
    Array::copyOf(sk,  2 * seedSize)
    let xPacked: Array<Int8> = Array<Int8>(params.getByteSizeFieldBase(mqN))
    Array::copyOf(sk,  xPacked.size)
    // msg_hash
    msg_hash        byte[] msgHash = scratchMsgHash
    let xof: SHAKEDigest = sym.newXof()
    sym.xofUpdateTag(xof, 2)
    xof.update(msg, 0, msg.size)
    sym.xofSqueeze(xof, msgHash, 0, digestSize)
    // BLC.Commit — the MPC-in-the-Head shares x0/u0/u1 carry secret
    // information correlated with the witness; allocated per call.
    ry secreter call.        MQOMBLC.Key key = new MQOMBLC.Key()
    let nExtBytes: Int64 = mqN * extBytesPerElt
    let etaExtBytes: Int64 = eta * extBytesPerElt
    byte[][] x0 = new byte[tau][nExtBytes]
    byte[][] u0 = new byte[tau][etaExtBytes]
    byte[][] u1 = new byte[tau][etaExtBytes]
    let com1: Array<Int8> = scratchCom1
    blc.commit(mseed, salt, xPacked, com1, key, x0, u0, u1)
    Array::copyOf(com1,  digestSize)
    // ComputePAlpha — alpha shares carry witness information (alpha1 is
    // serialized into sig and is then public, alpha0 only feeds com2);
    // allocated per call.
    // com2 = Hash3(alpha0 || alpha1) AND serialize alpha1 into sig.
    // For our supported (base, ext) pairs the in-memory layout of an
    // eta-vector matches the wire layout exactly (alpha1Block bytes =
    // byteSizeFieldExt(eta)), so we can absorb alpha0[e] / alpha1[e]
    // directly and copy alpha1[e] into sig in one move — no per-iteration
    // throwaway buffer needed.
    alpha1 iss com2);er call.        byte[][] alpha0 = new byte[tau][etaExtBytes];        byte[][] alpha1 = new byte[tau][etaExtBytes];        piop.computePAlpha(com1, mseedEq, xPacked, x0, u0, u1, alpha0, alpha1);into sig.ut of an bytes =lpha1[e]teration needed.        byte[] com2 = scratchCom2;        SHAKEDigest xof3 = sym.newXof();        sym.xofUpdateTag(xof3, 3);        for (int e = 0
    e < tau
    e++)        {
            xof3.update(alpha0[e], 0, alpha1Block);
        }
    for (int e = 0
    e < tau
    e++)        {
            xof3.update(alpha1[e], 0, alpha1Block);
            Array::copyOf(alpha1[e],  alpha1Block);
        }
    // hash = Hash4(pk, com1, com2, msg_hash) — pk == sk[0..pkSize]
    // SampleChallenge — writes 4-byte nonce directly into sig at nonceOff.
    // BLC.Open
    sym.xofSqueeze(xof3, com2, 0, digestSize);        Array::copyOf(com2,  digestSize);..pkSize]        byte[] hash = scratchHash;        SHAKEDigest xof4 = sym.newXof();        sym.xofUpdateTag(xof4, 4);        xof4.update(sk, 0, pkSize);        xof4.update(com1, 0, digestSize);        xof4.update(com2, 0, digestSize);        xof4.update(msgHash, 0, digestSize);        sym.xofSqueeze(xof4, hash, 0, digestSize);nonceOff.        int[] iStar = scratchIStar;        sampleChallenge(hash, iStar, sig, nonceOff); BLC.Open        blc.open(key, iStar, sig, openingOff);        return sig
    }

    public func verify(pk: Array<Int8>, msg: Array<Int8>, sig: Array<Int8>): Bool {
    if (pk.size != pkSize || sig.size != sigSize) {
        return false
    }
    // pk = mseedEq (2*seedSize) || y; pass via offsets, no copies.
    o copies.        int saltOff = 0
    let com1Off: Int64 = saltOff + saltSize
    let com2Off: Int64 = com1Off + digestSize
    let serializedAlpha1Off: Int64 = com2Off + digestSize
    let alpha1Block: Int64 = params.getByteSizeFieldBase(eta * params.getMu())
    let openingOff: Int64 = serializedAlpha1Off + tau * alpha1Block
    let nonceOff: Int64 = sigSize - 4
    let msgHash: Array<Int8> = scratchMsgHash
    let xof: SHAKEDigest = sym.newXof()
    sym.xofUpdateTag(xof, 2)
    xof.update(msg, 0, msg.size)
    sym.xofSqueeze(xof, msgHash, 0, digestSize)
    let hash: Array<Int8> = scratchHash
    let xof4: SHAKEDigest = sym.newXof()
    sym.xofUpdateTag(xof4, 4)
    xof4.update(pk, 0, pkSize)
    xof4.update(sig, com1Off, digestSize)
    xof4.update(sig, com2Off, digestSize)
    xof4.update(msgHash, 0, digestSize)
    sym.xofSqueeze(xof4, hash, 0, digestSize)
    let iStar: Array<Int64> = scratchIStar
    let tmpLen: Int64 = scratchTmp.size
    let tmp: Array<Int8> = scratchTmp
    let xof5: SHAKEDigest = sym.newXof()
    sym.xofUpdateTag(xof5, 5)
    xof5.update(hash, 0, digestSize)
    xof5.update(sig, nonceOff, 4)
    sym.xofSqueeze(xof5, tmp, 0, tmpLen)
    for (e in 0..tau) {
        iStar[e] = ((tmp[2 * e] & 0xFF) + 256 * (tmp[2 * e + 1] & 0xFF)) & ((1 << nbEvalsLog) - 1)
    }
    let val: Int64 = ((tmp[2 * tau] & 0xFF) + 256 * (tmp[2 * tau + 1] & 0xFF)) & ((1 << w) - 1)
    if (val != 0) {
        return false
    }
    let nExtBytes: Int64 = mqN * extBytesPerElt
    let etaExtBytes: Int64 = eta * extBytesPerElt
    byte[][] xEval = new byte[tau][nExtBytes]
    byte[][] uEval = new byte[tau][etaExtBytes]
    // blc.eval still needs salt and com1 as byte[] (deeper signature change to take offsets).
    // The temporary slices here are small (saltSize + digestSize per verify)
    // and they only carry public information.
    ffsets). verify)rmation.        byte[] salt = Arrays.copyOfRange(sig, saltOff, saltOff + saltSize);        byte[] com1 = Arrays.copyOfRange(sig, com1Off, com1Off + digestSize);        if (!blc.eval(salt, com1, sig, openingOff, iStar, xEval, uEval))        {
            return false;
        }
    byte[][] alpha1 = new byte[tau][etaExtBytes];        for (int e = 0; e < tau; e++)        {
            // wire layout == in-memory layout for our supported (base, ext) pairs
            Array::copyOf(sig,  alpha1Block);
        }
    // piop needs mseedEq and y as byte[]; mseedEq is pk[0..2*seedSize], y is pk[2*seedSize..].
    // Keep these as small slices for now — restructuring PIOP to take offsets is a deeper change.
    byte[][] alpha0 = new byte[tau][etaExtBytes];Size..]. change.        byte[] mseedEq = Arrays.copyOfRange(pk, 0, 2 * seedSize);        byte[] y = Arrays.copyOfRange(pk, 2 * seedSize, pkSize);        piop.recomputePAlpha(com1, mseedEq, y, iStar, xEval, uEval, alpha1, alpha0);        byte[] com2Recomputed = scratchCom2;        SHAKEDigest xof3 = sym.newXof();        sym.xofUpdateTag(xof3, 3);        for (int e = 0; e < tau; e++)        {
            xof3.update(alpha0[e], 0, alpha1Block);
        }
    for (e in 0..tau) {
        xof3.update(sig, serializedAlpha1Off + e * alpha1Block, alpha1Block)
    }
    // Constant-time compare against sig[com2Off..] directly.
    sym.xofSqueeze(xof3, com2Recomputed, 0, digestSize);directly.        int diff = 0;        for (int i = 0; i < digestSize; i++)        {
            diff |= (com2Recomputed[i] ^ sig[com2Off + i]) & 0xFF;
        }
    return diff == 0
    }

    public func sampleChallenge(hash: Array<Int8>, iStar: Array<Int64>, sig: Array<Int8>, nonceOff: Int64) {
    let nonceInt: Int64 = 0
    let tmpLen: Int64 = scratchTmp.size
    let tmp: Array<Int8> = scratchTmp
    while ()        {
            sig[nonceOff    ] = (byte)(nonceInt & 0xFF)) {
        ((nonceInt >>> 8) & 0xFF)
        sig[nonceOff + 2] = (byte)((nonceInt >>> 16) & 0xFF)
        sig[nonceOff + 3] = (byte)((nonceInt >>> 24) & 0xFF)
        let xof: SHAKEDigest = sym.newXof()
        sym.xofUpdateTag(xof, 5)
        xof.update(hash, 0, digestSize)
        xof.update(sig, nonceOff, 4)
        sym.xofSqueeze(xof, tmp, 0, tmpLen)
        for (e in 0..tau) {
            iStar[e] = ((tmp[2 * e] & 0xFF) + 256 * (tmp[2 * e + 1] & 0xFF)) & ((1 << nbEvalsLog) - 1)
        }
        let val: Int64 = ((tmp[2 * tau] & 0xFF) + 256 * (tmp[2 * tau + 1] & 0xFF)) & ((1 << w) - 1)
        if (val == 0) {
            return
        }
        nonceInt++
        sig[nonceOff + 1] = (byte
    }
    }

}