// XMSSSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSSigner
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::ExhaustedPrivateKeyException
use bouncycastle::pqc::crypto::StateAwareMessageSigner
use bouncycastle::util::Arrays

class XMSSSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            initSign = true;
            hasGenerated = false;
            privateKey = (XMSSPrivateKeyParameters)param;
            params = privateKey.getParameters() {
    }
    else        {
            initSign = false;
            publicKey = (XMSSPublicKeyParameters)param;

            params = publicKey.getParameters();
        }
    wotsPlus = params.getWOTSPlus()
    khf = wotsPlus.getKhf()
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (message == null)        {
            throw new NullPointerException("message == null") {
    }
    if (initSign)        {
            if (privateKey == null)
            {
                throw new IllegalStateException("signing key no longer usable") {
        ;
            }
    }
    else        {
            throw new IllegalStateException("signer not initialized for signature generation");
        }
    synchronized (privateKey)        {
            if (privateKey.getUsagesRemaining() <= 0)
            {
                throw new ExhaustedPrivateKeyException("no usages of private key remaining");
            }
            if (privateKey.getBDSState().getAuthenticationPath().isEmpty())
            {
                throw new IllegalStateException("not initialized");
            }

            try
            {
                int index = privateKey.getIndex();

                hasGenerated = true;

                /* create (randomized keyed) messageDigest of message */
                byte[] random = khf.PRF(privateKey.getSecretKeyPRF(), XMSSUtil.toBytesBigEndian(index, 32));
                byte[] concatenated = Arrays.concatenate(random, privateKey.getRoot(),
                    XMSSUtil.toBytesBigEndian(index, params.getTreeDigestSize()));
                byte[] messageDigest = khf.HMsg(concatenated, message);

                /* create signature for messageDigest */
                OTSHashAddress otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder().withOTSAddress(index).build();
                WOTSPlusSignature wotsPlusSignature = wotsSign(messageDigest, otsHashAddress);
                return new XMSSSignature.Builder(params).withIndex(index).withRandom(random)
                    .withWOTSPlusSignature(wotsPlusSignature)
                    .withAuthPath(privateKey.getBDSState().getAuthenticationPath())
                    .build().toByteArray();
            }
            finally
            {
                privateKey.getBDSState().markUsed();
                privateKey.rollKey();
            }
        }
    }

    public func getUsagesRemaining(): Int64 {
    return privateKey.getUsagesRemaining()
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    // parse signature and public key
    ic key */        XMSSSignature sig
    try        {
            sig = new XMSSSignature.Builder(params).withSignature(signature).build();
        }
    catch (RuntimeException e)        {
            // malformed/truncated signature: do not propagate ArrayIndexOutOfBoundsException
            // (short header) or IllegalArgumentException (wrong length)
            return false;
        }
    // generate public key
    ate public key */        int index = sig.getIndex()
    // reinitialize WOTS+ object
    e WOTS+ object */        wotsPlus.importKeys(new byte[params.getTreeDigestSize()], publicKey.getPublicSeed())
    // create message digest
    message digest */        byte[] concatenated = Arrays.concatenate(sig.getRandom(), publicKey.getRoot(),            XMSSUtil.toBytesBigEndian(index, params.getTreeDigestSize()))
    let messageDigest: Array<Int8> = khf.HMsg(concatenated, message)
    let xmssHeight: Int64 = params.getHeight()
    let indexLeaf: Int64 = XMSSUtil.getLeafIndex(index, xmssHeight)
    // get root from signature
    from signature */        OTSHashAddress otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder().withOTSAddress(index).build()
    let rootNodeFromSignature: XMSSNode = XMSSVerifierUtil.getRootNodeFromSignature(wotsPlus, xmssHeight, messageDigest, sig, otsHashAddress, indexLeaf)
    return Arrays.constantTimeAreEqual(rootNodeFromSignature.getValue(), publicKey.getRoot())
    }

    public func getUpdatedPrivateKey(): AsymmetricKeyParameter {
    // if we've generated a signature return the last private key generated
    // if we've only initialised leave it in place and return the next one instead.
    eneratedinstead.        synchronized (privateKey)        {
            if (hasGenerated)
            {
                XMSSPrivateKeyParameters privKey = privateKey;

                privateKey = null;

                return privKey;
            }
            else
            {
                XMSSPrivateKeyParameters privKey = privateKey;

                if (privKey != null)
                {
                    privateKey = privateKey.getNextKey();
                }

                return privKey;
            }
        }
    }

    public func wotsSign(messageDigest: Array<Int8>, otsHashAddress: OTSHashAddress): WOTSPlusSignature {
    if (messageDigest.size != params.getTreeDigestSize())        {
            throw new IllegalArgumentException("size of messageDigest needs to be equal to size of digest") {
    }
    if (otsHashAddress == null)        {
            throw new NullPointerException("otsHashAddress == null") {
    }
    // (re)initialize WOTS+ instance
    stance */        wotsPlus.importKeys(wotsPlus.getWOTSPlusSecretKey(privateKey.getSecretKeySeed(), otsHashAddress), privateKey.getPublicSeed())
    // create WOTS+ signature
    nature */        return wotsPlus.sign(messageDigest, otsHashAddress)
    }

}