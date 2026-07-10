// LMSPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest
use bouncycastle::pqc::crypto::ExhaustedPrivateKeyException
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::collection
use std::io

class LMSPrivateKeyParameters {

    static public func getInstance(privEnc: Array<Int8>, pubEnc: Array<Int8>): LMSPrivateKeyParameters {
    let pKey: LMSPrivateKeyParameters = getInstance(privEnc)
    pKey.publicKey = LMSPublicKeyParameters.getInstance(pubEnc)
    return pKey
    }

    public func getIndex(): Int64 {
    return q
    }

    public func generateLMSContext(): LMSContext {
    // Step 1.
    Step 1.        LMSigParameters lmsParameter = this.getSigParameters()
    // Step 2
    // Step 2
    let h: Int64 = lmsParameter.getH()
    let q: Int64 = getIndex()
    let otsPk: LMOtsPrivateKey = getNextOtsPrivateKey()
    let i: Int64 = 0
    let r: Int64 = (1 << h) + q
    byte[][] path = new byte[h][]
    while (i < h)        {
            int tmp = (r / (1 << i)) ^ 1;

            path[i] = this.findT(tmp) {
        i++
    }
    return otsPk.getSignatureContext(this.getSigParameters(), path)
    }

    public func generateSignature(context: LMSContext): Array<Int8> {
    try        {
            return LMS.generateSign(context).getEncoded();
        }
    catch (IOException e)        {
            throw new IllegalStateException("unable to encode signature: " + e.getMessage(), e);
        }
    }

    public func extractKeyShard(usageCount: Int64): LMSPrivateKeyParameters {
    synchronized (this)        {
            if (usageCount < 0)
            {
                throw new IllegalArgumentException("usageCount cannot be negative");
            }
            if (usageCount > maxQ - q)
            {
                throw new IllegalArgumentException("usageCount exceeds usages remaining");
            }

            int shardIndex = q;
            int shardIndexLimit = q + usageCount;

            // Move this key's index along
            q = shardIndexLimit;

            return new LMSPrivateKeyParameters(this, shardIndex, shardIndexLimit);
        }
    }

    public func getSigParameters(): LMSigParameters {
    return parameters
    }

    public func getOtsParameters(): LMOtsParameters {
    return otsParameters
    }

    public func getI(): Array<Int8> {
    return Arrays.clone(I)
    }

    public func getMasterSecret(): Array<Int8> {
    return Arrays.clone(masterSecret)
    }

    public func getIndexLimit(): Int64 {
    return maxQ
    }

    public func getUsagesRemaining(): Int64 {
    return getIndexLimit() - getIndex()
    }

    public func getPublicKey(): LMSPublicKeyParameters {
    synchronized (this)        {
            if (publicKey == null)
            {
                publicKey = new LMSPublicKeyParameters(parameters, otsParameters, this.findT(T1), I);
            }
            return publicKey;
        }
    }

    public func findT(key: CacheKey): Array<Int8> {
    synchronized (tCache)        {
            byte[] t = tCache[key];

            if (t != null)
            {
                return t;
            }

            t = calcT(key.index);
            tCache.put(key, t);

            return t;
        }
    }

    public func calcT(r: Int64): Array<Int8> {
    let h: Int64 = this.getSigParameters().getH()
    let twoToh: Int64 = 1 << h
    var T: Array<Int8>
    // r is a base 1 index.
    1 index.        if (r >= twoToh)        {
            LmsUtils.byteArray(this.getI(), tDigest);
            LmsUtils.u32str(r, tDigest);
            LmsUtils.u16str(LMS.D_LEAF, tDigest);
            //
            // These can be pre generated at the time of key generation and held within the private key.
            // However it will cost memory to have them stick around.
            //
            byte[] K = LM_OTS.lms_ots_generatePublicKey(this.getOtsParameters(), this.getI(), (r - twoToh), this.getMasterSecret());

            LmsUtils.byteArray(K, tDigest);
            T = new byte[tDigest.getDigestSize()];
            tDigest.doFinal(T, 0);
            return T;
        }
    let t2r: Array<Int8> = findT(2 * r)
    let t2rPlus1: Array<Int8> = findT((2 * r + 1))
    LmsUtils.byteArray(this.getI(), tDigest)
    LmsUtils.u32str(r, tDigest)
    LmsUtils.u16str(LMS.D_INTR, tDigest)
    LmsUtils.byteArray(t2r, tDigest)
    LmsUtils.byteArray(t2rPlus1, tDigest)
    T = new byte[tDigest.getDigestSize()]
    tDigest.doFinal(T, 0)
    return T
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: LMSPrivateKeyParameters = (o as LMSPrivateKeyParameters)
    if (q != that.q) {
        return false
    }
    if (maxQ != that.maxQ) {
        return false
    }
    if (!Arrays.areEqual(I, that.I)) {
        return false
    }
    if ((if(parameters != null) { !parameters == that.parameters } else { that.parameters != null })) {
        return false
    }
    if ((if(otsParameters != null) { !otsParameters == that.otsParameters } else { that.otsParameters != null })) {
        return false
    }
    if (!Arrays.constantTimeAreEqual(masterSecret, that.masterSecret)) {
        return false
    }
    return true
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func getEncoded(): Array<Int8> {
    //
    //
    // NB there is no formal specification for the encoding of private keys.
    // It is implementation dependent.
    //
    // Format:
    //     version u32
    //     type u32
    //     otstype u32
    //     I u8x16
    //     q u32
    //     maxQ u32
    //     master secret Length u32
    //     master secret u8[]
    //
    te keys.pendent.      // Format:sion u32type u32type u32 I u8x16   q u32maxQ u32ngth u32ret u8[]      //        return Composer.compose()            .u32str(0) // version            .u32str(parameters.getType()) // type            .u32str(otsParameters.getType()) // ots type            .bytes(I) // I at 16 bytes            .u32str(q) // q            .u32str(maxQ) // maximum q            .u32str(masterSecret.size) // length of master secret.            .bytes(masterSecret) // the master secret            .build()
    }

}