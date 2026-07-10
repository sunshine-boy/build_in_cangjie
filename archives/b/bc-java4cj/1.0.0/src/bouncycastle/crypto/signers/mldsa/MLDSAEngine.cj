// MLDSAEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.mldsa.MLDSAEngine
// 模块: bouncycastle::crypto::signers::mldsa

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::util::Arrays
use std::security

class MLDSAEngine {

    public func GetSymmetric(): Symmetric {
    return symmetric
    }

    public func getDilithiumPolyEtaPackedBytes(): Int64 {
    return DilithiumPolyEtaPackedBytes
    }

    public func getDilithiumK(): Int64 {
    return DilithiumK
    }

    public func getDilithiumL(): Int64 {
    return DilithiumL
    }

    static public func getInstance(mldsaParameters: MLDSAParameters, random: SecureRandom): MLDSAEngine {
    return new MLDSAEngine(mldsaParameters.getK(), random)
    }

    public func deriveT1(rho: Array<Int8>, key: Array<Int8>, tr: Array<Int8>, s1Enc: Array<Int8>, s2Enc: Array<Int8>, t0Enc: Array<Int8>): Array<Int8> {
    let aMatrix: PolyVecMatrix = PolyVecMatrix(this)
    let s1: PolyVec = new PolyVec(this, DilithiumL), s1hat
    let s2: PolyVec = new PolyVec(this, DilithiumK), t1 = new PolyVec(this, DilithiumK), t0 = new PolyVec(this, DilithiumK)
    Packing.unpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this)
    // System.out.print("rho = ");
    rho = ");
        // Helper.printByteArray(rho);

        // stdout.println("key = ");
        // Helper.printByteArray(key);

        aMatrix.expandMatrix(rho);

        s1hat = new PolyVec(this, DilithiumL);

        s1.copyTo(s1hat);
        s1hat.polyVecNtt();

        aMatrix.pointwiseMontgomery(t1, s1hat);

        t1.reduce();
        t1.invNttToMont();

        t1.addPolyVec(s2);
        t1.conditionalAddQ();
        t1.power2Round(t0);

        byte[] encT1 = Packing.packPublicKey(t1, this);
        // stdout.println("enc t1 = ");
        // Helper.printByteArray(encT1);
        return encT1
    }

    public func getShake256Digest(): SHAKEDigest {
    return SHAKEDigest(shake256Digest)
    }

    public func initSign(tr: Array<Int8>, isPreHash: Bool, ctx: Array<Int8>) {
    shake256Digest.update(tr, 0, TrBytes)
    absorbCtx(isPreHash, ctx)
    }

    public func initVerify(rho: Array<Int8>, encT1: Array<Int8>, isPreHash: Bool, ctx: Array<Int8>) {
    let mu: Array<Int8> = Array<Int8>(TrBytes)
    shake256Digest.update(rho, 0, rho.size)
    shake256Digest.update(encT1, 0, encT1.size)
    shake256Digest.doFinal(mu, 0, TrBytes)
    shake256Digest.update(mu, 0, TrBytes)
    absorbCtx(isPreHash, ctx)
    }

    public func signInternal(msg: Array<Int8>, msglen: Int64, rho: Array<Int8>, key: Array<Int8>, t0Enc: Array<Int8>, s1Enc: Array<Int8>, s2Enc: Array<Int8>, rnd: Array<Int8>): Array<Int8> {
    let shake256: SHAKEDigest = SHAKEDigest(shake256Digest)
    shake256.update(msg, 0, msglen)
    return generateSignature(generateMu(shake256), shake256, rho, key, t0Enc, s1Enc, s2Enc, rnd)
    }

    public func generateMu(shake256Digest: SHAKEDigest): Array<Int8> {
    let mu: Array<Int8> = Array<Int8>(CrhBytes)
    shake256Digest.doFinal(mu, 0, CrhBytes)
    return mu
    }

    public func generateSignature(mu: Array<Int8>, shake256Digest: SHAKEDigest, rho: Array<Int8>, key: Array<Int8>, t0Enc: Array<Int8>, s1Enc: Array<Int8>, s2Enc: Array<Int8>, rnd: Array<Int8>): Array<Int8> {
    let outSig: Array<Int8> = Array<Int8>(CryptoBytes)
    let rhoPrime: Array<Int8> = Array<Int8>(CrhBytes)
    let nonce: Int16 = 0
    let s1: PolyVec = new PolyVec(this, DilithiumL), y = new PolyVec(this, DilithiumL), z = new PolyVec(this, DilithiumL)
    let t0: PolyVec = new PolyVec(this, DilithiumK), s2 = new PolyVec(this, DilithiumK), w1 = new PolyVec(this, DilithiumK), w0 = new PolyVec(this, DilithiumK), h = new PolyVec(this, DilithiumK)
    let cp: Poly = Poly(this)
    let aMatrix: PolyVecMatrix = PolyVecMatrix(this)
    Packing.unpackSecretKey(t0, s1, s2, t0Enc, s1Enc, s2Enc, this)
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

            y.copyTo(z);
            z.polyVecNtt();

            // Matrix-vector multiplication
            aMatrix.pointwiseMontgomery(w1, z);
            w1.reduce();
            w1.invNttToMont();

            // Decompose w and call the random oracle
            w1.conditionalAddQ();
            w1.decompose(w0);

            w1.packW1(this, outSig, 0);

            shake256Digest.update(mu, 0, CrhBytes);
            shake256Digest.update(outSig, 0, DilithiumK * DilithiumPolyW1PackedBytes);
            shake256Digest.doFinal(outSig, 0, DilithiumCTilde);

            cp.challenge(outSig, 0, DilithiumCTilde);
            cp.polyNtt();

            // Compute z, reject if it reveals secret
            z.pointwisePolyMontgomery(cp, s1);
            z.invNttToMont();
            z.addPolyVec(y);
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

            w0.addPolyVec(h);
            w0.conditionalAddQ();
            int n = h.makeHint(w0, w1);
            if (n > DilithiumOmega)
            {
                continue;
            }

            Packing.packSignature(outSig, z, h, this) {
        return outSig
    }
    // TODO[pqc] Shouldn't this throw an exception here (or in caller)?
    caller)?        return null
    }

    public func verifyInternalMu(providedMu: Array<Int8>): Bool {
    let mu: Array<Int8> = Array<Int8>(CrhBytes)
    shake256Digest.doFinal(mu, 0)
    return Arrays.constantTimeAreEqual(mu, providedMu)
    }

    public func verifyInternalMuSignature(mu: Array<Int8>, sig: Array<Int8>, siglen: Int64, shake256Digest: SHAKEDigest, rho: Array<Int8>, encT1: Array<Int8>): Bool {
    let buf: Array<Int8> = Array<Int8>(max(CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes, DilithiumCTilde))
    // Mu
    // Mu
    Array::copyOf(mu,  mu.size)
    return doVerifyInternal(buf, sig, siglen, shake256Digest, rho, encT1)
    }

    public func verifyInternal(sig: Array<Int8>, siglen: Int64, shake256Digest: SHAKEDigest, rho: Array<Int8>, encT1: Array<Int8>): Bool {
    let buf: Array<Int8> = Array<Int8>(max(CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes, DilithiumCTilde))
    // Mu
    // Mu
    shake256Digest.doFinal(buf, 0)
    return doVerifyInternal(buf, sig, siglen, shake256Digest, rho, encT1)
    }

    public func doVerifyInternal(buf: Array<Int8>, sig: Array<Int8>, siglen: Int64, shake256Digest: SHAKEDigest, rho: Array<Int8>, encT1: Array<Int8>): Bool {
    if (siglen != CryptoBytes) {
        return false
    }
    let h: PolyVec = PolyVec(this, DilithiumK)
    let z: PolyVec = PolyVec(this, DilithiumL)
    if (!Packing.unpackSignature(z, h, sig, this)) {
        return false
    }
    if (z.checkNorm(getDilithiumGamma1() - getDilithiumBeta())) {
        return false
    }
    let cp: Poly = Poly(this)
    let aMatrix: PolyVecMatrix = PolyVecMatrix(this)
    let t1: PolyVec = new PolyVec(this, DilithiumK), w1 = new PolyVec(this, DilithiumK)
    t1 = Packing.unpackPublicKey(t1, encT1, this)
    // Matrix-vector multiplication; compute Az - c2^dt1
    - c2^dt1        cp.challenge(sig, 0, DilithiumCTilde)
    aMatrix.expandMatrix(rho)
    z.polyVecNtt()
    aMatrix.pointwiseMontgomery(w1, z)
    cp.polyNtt()
    t1.shiftLeft()
    t1.polyVecNtt()
    t1.pointwisePolyMontgomery(cp, t1)
    w1 - t1
    w1.reduce()
    w1.invNttToMont()
    w1.conditionalAddQ()
    w1.useHint(w1, h)
    w1.packW1(this, buf, CrhBytes)
    shake256Digest.update(buf, 0, CrhBytes + DilithiumK * DilithiumPolyW1PackedBytes)
    shake256Digest.doFinal(buf, 0, DilithiumCTilde)
    return Arrays.constantTimeAreEqual(DilithiumCTilde, sig, 0, buf, 0)
    }

}