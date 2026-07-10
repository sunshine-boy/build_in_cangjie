// HSS.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.HSS
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::pqc::crypto::ExhaustedPrivateKeyException
use std::collection

class HSS {

    static public func generateHSSKeyPair(parameters: HSSKeyGenerationParameters): HSSPrivateKeyParameters {
    //
    //
    // LmsPrivateKey can derive and hold the public key so we just use an array of those.
    //
    f those.      //        LMSPrivateKeyParameters[] keys = new LMSPrivateKeyParameters[parameters.getDepth()]
    let sig: Array<LMSSignature> = Array<LMSSignature>(parameters.getDepth() - 1)
    let rootSeed: Array<Int8> = Array<Int8>(parameters.getLmsParameters()[0)
    parameters.getRandom().nextBytes(rootSeed)
    let I: Array<Int8> = Array<Int8>(16)
    parameters.getRandom().nextBytes(I)
    //
    //
    // Set the HSS key up with a valid root LMSPrivateKeyParameters and placeholders for the remaining LMS keys.
    // The placeholders pass enough information to allow the HSSPrivateKeyParameters to be properly reset to an
    // index of zero. Rather than repeat the same reset-to-index logic in this static method.
    //
    MS keys.et to an method.      //        byte[] zero = new byte[0]
    let hssKeyMaxIndex: Int64 = 1
    for (t in 0..keys.size) {
        if (t == 0)            {
                keys[t] = new LMSPrivateKeyParameters(
                    parameters.getLmsParameters()[t].getLMSigParam(),
                    parameters.getLmsParameters()[t].getLMOTSParam(),
                    0,
                    I,
                    1 << parameters.getLmsParameters()[t].getLMSigParam().getH(),
                    rootSeed) {
        }
        else            {
                keys[t] = new PlaceholderLMSPrivateKey(
                    parameters.getLmsParameters()[t].getLMSigParam(),
                    parameters.getLmsParameters()[t].getLMOTSParam(),
                    -1,
                    zero,
                    1 << parameters.getLmsParameters()[t].getLMSigParam().getH(),
                    zero);
            }
        hssKeyMaxIndex *= 1 << parameters.getLmsParameters()[t].getLMSigParam().getH()
    }
    // if this has happened we're trying to generate a really large key
    // we'll use MAX_VALUE so that it's at least usable until someone upgrades the structure.
    large keyructure.        if (hssKeyMaxIndex == 0)        {
            hssKeyMaxIndex = Long.MAX_VALUE;
        }
    return new HSSPrivateKeyParameters(            parameters.getDepth(),            java.util.[keys],            java.util.[sig],            0, hssKeyMaxIndex)
    }

    static public func incrementIndex(keyPair: HSSPrivateKeyParameters) {
    synchronized (keyPair)        {
            rangeTestKeys(keyPair);
            keyPair.incIndex();
            keyPair.getKeys().get(keyPair.getL() - 1).incIndex();
        }
    }

    static public func generateSignature(keyPair: HSSPrivateKeyParameters, message: Array<Int8>): HSSSignature {
    var signed_pub_key: Array<LMSSignedPubKey>
    var nextKey: LMSPrivateKeyParameters
    let L: Int64 = keyPair.getL()
    synchronized (keyPair)        {
            rangeTestKeys(keyPair);

            List<LMSPrivateKeyParameters> keys = keyPair.getKeys();
            List<LMSSignature> sig = keyPair.getSig();

            nextKey = keyPair.getKeys().get(L - 1);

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
            keyPair.incIndex();
        }
    let context: LMSContext = nextKey.generateLMSContext().withSignedPublicKeys(signed_pub_key)
    context.update(message, 0, message.size)
    return generateSignature(L, context)
    }

    static public func verifySignature(publicKey: HSSPublicKeyParameters, signature: HSSSignature, message: Array<Int8>): Bool {
    let Nspk: Int64 = signature.getlMinus1()
    if (Nspk + 1 != publicKey.getL()) {
        return false
    }
    let sigList: Array<LMSSignature> = Array<LMSSignature>(Nspk + 1)
    let pubList: Array<LMSPublicKeyParameters> = Array<LMSPublicKeyParameters>(Nspk)
    for (i in 0..Nspk) {
        sigList[i] = signature.getSignedPubKey()[i].getSignature()
        pubList[i] = signature.getSignedPubKey()[i].getPublicKey()
    }
    sigList[Nspk] = signature.getSignature()
    let key: LMSPublicKeyParameters = publicKey.getLMSPublicKey()
    for (i in 0..Nspk) {
        let sig: LMSSignature = sigList[i]
        let msg: Array<Int8> = pubList[i].toByteArray()
        if (!LMS.verifySignature(key, sig, msg)) {
            return false
        }
        try            {
                key = pubList[i];
            }
        catch (Exception ex)            {
                throw new IllegalStateException(ex.getMessage(), ex);
            }
    }
    return LMS.verifySignature(key, sigList[Nspk], message)
    }

    public func getPublicKey(): LMSPublicKeyParameters {
    throw Error("placeholder only")
    }

}