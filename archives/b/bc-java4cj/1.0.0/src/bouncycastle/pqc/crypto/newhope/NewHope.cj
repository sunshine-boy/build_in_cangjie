// NewHope.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NewHope
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::digests::SHA3Digest
use std::security

class NewHope {

    static public func keygen(rand: SecureRandom, send: Array<Int8>, sk: Array<Int16>) {
    let seed: Array<Int8> = Array<Int8>(Params.SEED_BYTES)
    rand.nextBytes(seed)
    sha3(seed)
    // don't expose RNG output

        short[] a = new short[Params.N];
        generateA(a, seed);

        byte[] noiseSeed = new byte[32];
        rand.nextBytes(noiseSeed);

        Poly.getNoise(sk, noiseSeed, (byte)0);
        Poly.toNTT(sk);

        short[] e = new short[Params.N];
        Poly.getNoise(e, noiseSeed, (byte)1);
        Poly.toNTT(e);

        short[] r = new short[Params.N];
        Poly.pointWise(a, sk, r);

        short[] pk = new short[Params.N];
        Poly.add(r, e, pk);

        encodeA(send, pk, seed);
    }

    static public func sharedB(rand: SecureRandom, sharedKey: Array<Int8>, send: Array<Int8>, received: Array<Int8>) {
    if (received.size != SENDA_BYTES)        {
            throw new IllegalArgumentException("'received' has invalid length") {
    }
    let pkA: Array<Int16> = Array<Int16>(Params.N)
    let seed: Array<Int8> = Array<Int8>(Params.SEED_BYTES)
    decodeA(pkA, seed, received)
    let a: Array<Int16> = Array<Int16>(Params.N)
    generateA(a, seed)
    let noiseSeed: Array<Int8> = Array<Int8>(32)
    rand.nextBytes(noiseSeed)
    let sp: Array<Int16> = Array<Int16>(Params.N)
    Poly.getNoise(sp, noiseSeed, (byte)0)
    Poly.toNTT(sp)
    let ep: Array<Int16> = Array<Int16>(Params.N)
    Poly.getNoise(ep, noiseSeed, (byte)1)
    Poly.toNTT(ep)
    let bp: Array<Int16> = Array<Int16>(Params.N)
    Poly.pointWise(a, sp, bp)
    Poly.append(bp, ep, bp)
    let v: Array<Int16> = Array<Int16>(Params.N)
    Poly.pointWise(pkA, sp, v)
    Poly.fromNTT(v)
    let epp: Array<Int16> = Array<Int16>(Params.N)
    Poly.getNoise(epp, noiseSeed, (byte)2)
    Poly.append(v, epp, v)
    let c: Array<Int16> = Array<Int16>(Params.N)
    ErrorCorrection.helpRec(c, v, noiseSeed, (byte)3)
    encodeB(send, bp, c)
    ErrorCorrection.rec(sharedKey, v, c)
    if (!STATISTICAL_TEST)        {
            sha3(sharedKey) {
    }
    }

    static public func sharedA(sharedKey: Array<Int8>, sk: Array<Int16>, received: Array<Int8>) {
    if (received.size != SENDB_BYTES)        {
            throw new IllegalArgumentException("'received' has invalid length") {
    }
    let bp: Array<Int16> = Array<Int16>(Params.N)
    let c: Array<Int16> = Array<Int16>(Params.N)
    decodeB(bp, c, received)
    let v: Array<Int16> = Array<Int16>(Params.N)
    Poly.pointWise(sk, bp, v)
    Poly.fromNTT(v)
    ErrorCorrection.rec(sharedKey, v, c)
    if (!STATISTICAL_TEST)        {
            sha3(sharedKey) {
    }
    }

}