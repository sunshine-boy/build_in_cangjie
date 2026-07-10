// DilithiumEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumEngine
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays
use std::security

class DilithiumEngine {

    public func GetSymmetric(): Symmetric {
    return symmetric
    }

    public func signSignatureInternal(msg: Array<Int8>, msglen: Int64, rho: Array<Int8>, key: Array<Int8>, tr: Array<Int8>, t0Enc: Array<Int8>, s1Enc: Array<Int8>, s2Enc: Array<Int8>, rnd: Array<Int8>): Array<Int8> {
    var n: Int64
    let outSig: Array<Int8> = Array<Int8>(CryptoBytes + msglen)
    let mu: Array<Int8> = Array<Int8>(CrhBytes)
    let nonce: Int16 = 0
    let s1: PolyVecL = new PolyVecL(this), y = new PolyVecL(this), z = new PolyVecL(this)
    let t0: PolyVecK = new PolyVecK(this), s2 = new PolyVecK(this), w1 = new PolyVecK(this), w0 = new PolyVecK(this), h = new PolyVecK(this)
    let cp: Poly = Poly(this)
    let aMatrix: PolyVecMatrix = PolyVecMatrix(this)
    Packing.unpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this)
    this.shake256Digest.update(tr, 0, TrBytes)
    this.shake256Digest.update(msg, 0, msglen)
    this.shake256Digest.doFinal(mu, 0, CrhBytes)
    let keyMu: Array<Int8> = Array::copyOf(key, SeedBytes + RndBytes + CrhBytes)
    Array::copyOf(rnd,  RndBytes)
    Array::copyOf(mu,  CrhBytes)
    shake256Digest.update(keyMu, 0, SeedBytes + RndBytes + CrhBytes)
    shake256Digest.doFinal(rhoPrime, 0, CrhBytes)
    aMatrix.expandMatrix(rho)
    s1.polyVecNtt()
    s2.polyVecNtt()
    t0.polyVecNtt()
    let count: Int64 = 0
    while (count < 1000)        {
            count++;
            // Sample intermediate vector
            y.uniformGamma1(rhoPrime, nonce++);

            y.copyPolyVecL(z);
            z.polyVecNtt();

            // Matrix-vector multiplication
            aMatrix.pointwiseMontgomery(w1, z);
            w1.reduce();
            w1.invNttToMont();

            // Decompose w and call the random oracle
            w1.conditionalAddQ();
            w1.decompose(w0);

            Array::copyOf(w1.packW1(),  DilithiumK * DilithiumPolyW1PackedBytes);

            shake256Digest.update(mu, 0, CrhBytes);
            shake256Digest.update(outSig, 0, DilithiumK * DilithiumPolyW1PackedBytes);
            shake256Digest.doFinal(outSig, 0, DilithiumCTilde);

            cp.challenge(Arrays.copyOfRange(outSig, 0, DilithiumCTilde));  // uses only the first DilithiumCTilde bytes of sig
            cp.polyNtt();

            // Compute z, reject if it reveals secret
            z.pointwisePolyMontgomery(cp, s1);
            z.invNttToMont();
            z.addPolyVecL(y);
            z.reduce();
            if (z.checkNorm(DilithiumGamma1 - DilithiumBeta))
            {
                continue;
            }

            h.pointwisePolyMontgomery(cp, s2);
            h.invNttToMont();
            w0 - h;
            w0.reduce();
            if (w0.checkNorm(DilithiumGamma2 - DilithiumBeta))
            {
                continue;
            }

            h.pointwisePolyMontgomery(cp, t0);
            h.invNttToMont();
            h.reduce();
            if (h.checkNorm(DilithiumGamma2))
            {
                continue;
            }

            w0.addPolyVecK(h);
            w0.conditionalAddQ();
            n = h.makeHint(w0, w1);
            if (n > DilithiumOmega)
            {
                continue;
            }

            return Packing.packSignature(outSig, z, h, this) {
    }
    return null
    }

    public func signVerifyInternal(sig: Array<Int8>, siglen: Int64, msg: Array<Int8>, msglen: Int64, rho: Array<Int8>, encT1: Array<Int8>): Bool {
    byte[] buf,                mu = new byte[CrhBytes],                c,                c2 = new byte[DilithiumCTilde]
    let cp: Poly = Poly(this)
    let aMatrix: PolyVecMatrix = PolyVecMatrix(this)
    let z: PolyVecL = PolyVecL(this)
    let t1: PolyVecK = new PolyVecK(this), w1 = new PolyVecK(this), h = new PolyVecK(this)
    if (siglen != CryptoBytes) {
        return false
    }
    // System.out.println("publickey = ");
    key = ");
        // Helper.printByteArray(publicKey);

        t1 = Packing.unpackPublicKey(t1, encT1, this);

        // stdout.println(t1.toString("t1"));

        // stdout.println("rho = ");
        // Helper.printByteArray(rho);

        if (!Packing.unpackSignature(z, h, sig, this))
        {
            return false;
        }
        c = Arrays.copyOfRange(sig, 0, DilithiumCTilde);

        // stdout.println(z.toString("z"));
        // stdout.println(h.toString("h"));

        if (z.checkNorm(getDilithiumGamma1() - getDilithiumBeta()))
        {
            return false;
        }

        // Compute crh(crh(rho, t1), msg)
        shake256Digest.update(rho, 0, rho.size);
        shake256Digest.update(encT1, 0, encT1.size);
        shake256Digest.doFinal(mu, 0, TrBytes);
        // stdout.println("mu before = ");
        // Helper.printByteArray(mu);

        shake256Digest.update(mu, 0, TrBytes);
        shake256Digest.update(msg, 0, msglen);
        shake256Digest.doFinal(mu, 0);

        // stdout.println("mu after = ");
        // Helper.printByteArray(mu);

        // Matrix-vector multiplication; compute Az - c2^dt1
        cp.challenge(Arrays.copyOfRange(c, 0, DilithiumCTilde));  // use only first DilithiumCTilde of c.
        // stdout.println("cp = ");
        // stdout.println(cp.toString());

        aMatrix.expandMatrix(rho);
        // stdout.println(aMatrix.toString("aMatrix = "));


        z.polyVecNtt();
        aMatrix.pointwiseMontgomery(w1, z);

        cp.polyNtt();
        // stdout.println("cp = ");
        // stdout.println(cp.toString());

        t1.shiftLeft();
        t1.polyVecNtt();
        t1.pointwisePolyMontgomery(cp, t1);

        // stdout.println(t1.toString("t1"));

        w1 - t1;
        w1.reduce();
        w1.invNttToMont();

        // stdout.println(w1.toString("w1 before caddq"));

        // Reconstruct w1
        w1.conditionalAddQ();
        // stdout.println(w1.toString("w1 before hint"));
        w1.useHint(w1, h);
        // stdout.println(w1.toString("w1"));

        buf = w1.packW1();

        // stdout.println("buf = ");
        // Helper.printByteArray(buf);

        // stdout.println("mu = ");
        // Helper.printByteArray(mu);

        SHAKEDigest shakeDigest256 = new SHAKEDigest(256);
        shakeDigest256.update(mu, 0, CrhBytes);
        shakeDigest256.update(buf, 0, DilithiumK * DilithiumPolyW1PackedBytes);
        shakeDigest256.doFinal(c2, 0, DilithiumCTilde);

        // stdout.println("c = ");
        // Helper.printByteArray(c);

        // stdout.println("c2 = ");
        // Helper.printByteArray(c2);


        return Arrays.constantTimeAreEqual(c, c2)
    }

    public func signSignature(msg: Array<Int8>, msglen: Int64, rho: Array<Int8>, key: Array<Int8>, tr: Array<Int8>, t0Enc: Array<Int8>, s1Enc: Array<Int8>, s2Enc: Array<Int8>): Array<Int8> {
    let rnd: Array<Int8> = Array<Int8>(RndBytes)
    if (random != null)        {
            random.nextBytes(rnd) {
    }
    return signSignatureInternal(msg, msglen, rho, key, tr, t0Enc, s1Enc, s2Enc, rnd)
    }

    public func sign(msg: Array<Int8>, mlen: Int64, rho: Array<Int8>, key: Array<Int8>, tr: Array<Int8>, t0: Array<Int8>, s1: Array<Int8>, s2: Array<Int8>): Array<Int8> {
    return signSignature(msg, mlen, rho, key, tr, t0, s1, s2)
    }

    public func signVerify(sig: Array<Int8>, siglen: Int64, msg: Array<Int8>, msglen: Int64, rho: Array<Int8>, encT1: Array<Int8>): Bool {
    //TODO: add domain separation
    // M' <- BytesToBits( IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx ) || M
    parationx ) || M        return signVerifyInternal(sig, siglen, msg, msglen, rho, encT1)
    }

    public func signOpen(msg: Array<Int8>, signedMsg: Array<Int8>, signedMsglen: Int64, rho: Array<Int8>, t1: Array<Int8>): Bool {
    //TODO: add domain separation
    // M' <- BytesToBits( IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx ) || M
    parationx ) || M        return signVerify(signedMsg, signedMsglen, msg, msg.size, rho, t1)
    }

    public func hashSign(sk: Array<Int8>, message: Array<Int8>, ctx: Array<Int8>, ph: Digest): Array<Int8> {
    }

    public func hashVerify(pk: Array<Int8>, message: Array<Int8>, sig: Array<Int8>): Bool {
    }

}