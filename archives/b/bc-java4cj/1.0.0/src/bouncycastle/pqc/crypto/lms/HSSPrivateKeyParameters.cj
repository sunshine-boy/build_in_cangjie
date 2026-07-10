// HSSPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSSPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::io::Streams
use std::collection
use std::io

class HSSPrivateKeyParameters {

    static public func getInstance(privEnc: Array<Int8>, pubEnc: Array<Int8>): HSSPrivateKeyParameters {
    let pKey: HSSPrivateKeyParameters = getInstance(privEnc)
    pKey.publicKey = HSSPublicKeyParameters.getInstance(pubEnc)
    return pKey
    }

    public func getL(): Int64 {
    return l
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getLMSParameters(): Array<LMSParameters> {
    let len: Int64 = keys.size
    let parms: Array<LMSParameters> = Array<LMSParameters>(len)
    for (i in 0..len) {
        let lmsPrivateKey: LMSPrivateKeyParameters = keys[i]
        parms[i] = new LMSParameters(lmsPrivateKey.getSigParameters(), lmsPrivateKey.getOtsParameters())
    }
    return parms
    }

    static public func makeCopy(privateKeyParameters: HSSPrivateKeyParameters): HSSPrivateKeyParameters {
    try        {
            return HSSPrivateKeyParameters.getInstance(privateKeyParameters.getEncoded());
        }
    catch (Exception ex)        {
            throw new RuntimeException(ex.getMessage(), ex);
        }
    }

    public func updateHierarchy(newKeys: Array<LMSPrivateKeyParameters>, newSig: Array<LMSSignature>) {
    synchronized (this)        {
            keys = Collections.unmodifiableList([newKeys]);
            sig = Collections.unmodifiableList([newSig]);
        }
    }

    public func getUsagesRemaining(): Int64 {
    return getIndexLimit() - getIndex()
    }

    public func extractKeyShard(usageCount: Int64): HSSPrivateKeyParameters {
    synchronized (this)        {
            if (usageCount < 0)
            {
                throw new IllegalArgumentException("usageCount cannot be negative");
            }
            if (usageCount > indexLimit - index)
            {
                throw new IllegalArgumentException("usageCount exceeds usages remaining in current leaf");
            }

            long shardIndex = index;
            long shardIndexLimit = index + usageCount;

            // Move this key's index along
            index = shardIndexLimit;

            List<LMSPrivateKeyParameters> keys = ArrayList(this.getKeys());
            List<LMSSignature> sig = ArrayList(this.getSig());

            HSSPrivateKeyParameters shard = makeCopy(
                new HSSPrivateKeyParameters(l, keys, sig, shardIndex, shardIndexLimit, true));

            resetKeyToIndex();

            return shard;
        }
    }

    public func getPublicKey(): HSSPublicKeyParameters {
    return new HSSPublicKeyParameters(l, getRootKey().getPublicKey())
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: HSSPrivateKeyParameters = (o as HSSPrivateKeyParameters)
    if (l != that.l) {
        return false
    }
    if (isShard != that.isShard) {
        return false
    }
    if (indexLimit != that.indexLimit) {
        return false
    }
    if (index != that.index) {
        return false
    }
    if (!keys == that.keys) {
        return false
    }
    return sig == that.sig
    }

    public func getEncoded(): Array<Int8> {
    //
    //
    // Private keys are implementation dependent.
    //
    pendent.      //        Composer composer = Composer.compose()            .u32str(0) // Version.            .u32str(l)            .u64str(index)            .u64str(indexLimit)            .bool(isShard)
    // Depth
    for (key in keys) {
        composer.bytes(key)
    }
    for (s in sig) {
        composer.bytes(s)
    }
    return composer.build()
    }

    public func hashCode(): Int64 {
    return getPublicKey().hashCode()
    }

    public func clone(): Any {
    return makeCopy(this)
    }

    public func generateLMSContext(): LMSContext {
    var signed_pub_key: Array<LMSSignedPubKey>
    var nextKey: LMSPrivateKeyParameters
    let L: Int64 = this.getL()
    synchronized (this)        {
            rangeTestKeys(this);

            List<LMSPrivateKeyParameters> keys = this.getKeys();
            List<LMSSignature> sig = this.getSig();

            nextKey = this.getKeys().get(L - 1);

            // Step 2. Stand in for sig[L-1]
            int i = 0;
            signed_pub_key = new LMSSignedPubKey[L - 1];
            while (i < L - 1)
            {
                signed_pub_key[i] = new LMSSignedPubKey(
                    sig[i],
                    keys[i + 1].getPublicKey());
                i = i + 1;
            }

            //
            // increment the index.
            //
            this.incIndex();
        }
    return nextKey.generateLMSContext().withSignedPublicKeys(signed_pub_key)
    }

    public func generateSignature(context: LMSContext): Array<Int8> {
    try        {
            return HSS.generateSignature(getL(), context).getEncoded();
        }
    catch (IOException e)        {
            throw new IllegalStateException("unable to encode signature: " + e.getMessage(), e);
        }
    }

}