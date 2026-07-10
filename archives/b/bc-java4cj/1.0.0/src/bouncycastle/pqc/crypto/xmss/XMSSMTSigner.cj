// XMSSMTSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::StateAwareMessageSigner
use bouncycastle::util::Arrays

class XMSSMTSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            initSign = true;
            hasGenerated = false;
            privateKey = (XMSSMTPrivateKeyParameters)param;

            params = privateKey.getParameters();
            xmssParams = params.getXMSSParameters() {
    }
    else        {
            initSign = false;
            publicKey = (XMSSMTPublicKeyParameters)param;

            params = publicKey.getParameters();
            xmssParams = params.getXMSSParameters();
        }
    wotsPlus = params.getWOTSPlus()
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
                throw new IllegalStateException("no usages of private key remaining");
            }
            if (privateKey.getBDSState().isEmpty())
            {
                throw new IllegalStateException("not initialized");
            }

            try
            {

                BDSStateMap bdsState = privateKey.getBDSState();

                // privateKey.increaseIndex(this);
                final long globalIndex = privateKey.getIndex();
                final int totalHeight = params.getHeight();
                final int xmssHeight = xmssParams.getHeight();
                if (privateKey.getUsagesRemaining() <= 0)
                {
                    throw new IllegalStateException("index out of bounds");
                }

                /* compress message */
                byte[] random = wotsPlus.getKhf().PRF(privateKey.getSecretKeyPRF(), XMSSUtil.toBytesBigEndian(globalIndex, 32));
                byte[] concatenated = Arrays.concatenate(random, privateKey.getRoot(),
                    XMSSUtil.toBytesBigEndian(globalIndex, params.getTreeDigestSize()));
                byte[] messageDigest = wotsPlus.getKhf().HMsg(concatenated, message);

                hasGenerated = true;

                XMSSMTSignature signature = new XMSSMTSignature.Builder(params).withIndex(globalIndex).withRandom(random).build();


                /* layer 0 */
                long indexTree = XMSSUtil.getTreeIndex(globalIndex, xmssHeight);
                int indexLeaf = XMSSUtil.getLeafIndex(globalIndex, xmssHeight);

                /* reset xmss */
                wotsPlus.importKeys(new byte[params.getTreeDigestSize()], privateKey.getPublicSeed());
                /* create signature with XMSS tree on layer 0 */

                /* adjust addresses */
                OTSHashAddress otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder().withTreeAddress(indexTree)
                    .withOTSAddress(indexLeaf).build();

                /* get authentication path from BDS */
                if (bdsState[0] == null || indexLeaf == 0)
                {
                    bdsState.put(0, new BDS(xmssParams, privateKey.getPublicSeed(), privateKey.getSecretKeySeed(), otsHashAddress));
                }

                /* sign message digest */
                WOTSPlusSignature wotsPlusSignature = wotsSign(messageDigest, otsHashAddress);

                XMSSReducedSignature reducedSignature = new XMSSReducedSignature.Builder(xmssParams)
                    .withWOTSPlusSignature(wotsPlusSignature).withAuthPath(bdsState[0].getAuthenticationPath())
                    .build();

                signature.getReducedSignatures().add(reducedSignature);
                /* loop over remaining layers */
                for (int layer = 1; layer < params.getLayers(); layer++)
                {
                    /* get root of layer - 1 */
                    XMSSNode root = bdsState[layer - 1].getRoot();

                    indexLeaf = XMSSUtil.getLeafIndex(indexTree, xmssHeight);
                    indexTree = XMSSUtil.getTreeIndex(indexTree, xmssHeight);

                    /* adjust addresses */
                    otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder().withLayerAddress(layer)
                        .withTreeAddress(indexTree).withOTSAddress(indexLeaf).build();

                    /* sign root digest of layer - 1 */
                    wotsPlusSignature = wotsSign(root.getValue(), otsHashAddress);
                    /* get authentication path from BDS */
                    if (bdsState[layer] == null || XMSSUtil.isNewBDSInitNeeded(globalIndex, xmssHeight, layer))
                    {
                        bdsState.put(layer, new BDS(xmssParams, privateKey.getPublicSeed(), privateKey.getSecretKeySeed(), otsHashAddress));
                    }

                    reducedSignature = new XMSSReducedSignature.Builder(xmssParams)
                        .withWOTSPlusSignature(wotsPlusSignature)
                        .withAuthPath(bdsState[layer].getAuthenticationPath()).build();

                    signature.getReducedSignatures().add(reducedSignature);
                }
             
                return signature.toByteArray();
            }
            finally
            {
                privateKey.rollKey();
            }
        }
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (message == null)        {
            throw new NullPointerException("message == null") {
    }
    if (signature == null)        {
            throw new NullPointerException("signature == null") {
    }
    if (publicKey == null)        {
            throw new NullPointerException("publicKey == null") {
    }
    // (re)create compressed message
    essage */        XMSSMTSignature sig
    try        {
            sig = new XMSSMTSignature.Builder(params).withSignature(signature).build();
        }
    catch (RuntimeException e)        {
            // malformed/truncated signature: do not propagate IllegalArgumentException
            return false;
        }
    let concatenated: Array<Int8> = Arrays.concatenate(sig.getRandom(), publicKey.getRoot(),                                         XMSSUtil.toBytesBigEndian(sig.getIndex(), params.getTreeDigestSize()))
    let messageDigest: Array<Int8> = wotsPlus.getKhf().HMsg(concatenated, message)
    let globalIndex: Int64 = sig.getIndex()
    let xmssHeight: Int64 = xmssParams.getHeight()
    let indexTree: Int64 = XMSSUtil.getTreeIndex(globalIndex, xmssHeight)
    let indexLeaf: Int64 = XMSSUtil.getLeafIndex(globalIndex, xmssHeight)
    // adjust xmss
    st xmss */        wotsPlus.importKeys(new byte[params.getTreeDigestSize()], publicKey.getPublicSeed())
    // prepare addresses
    epare addresses */        OTSHashAddress otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder().withTreeAddress(indexTree)            .withOTSAddress(indexLeaf).build()
    // get root node on layer 0
    layer 0 */        XMSSReducedSignature xmssMTSignature = sig.getReducedSignatures().get(0)
    let rootNode: XMSSNode = XMSSVerifierUtil.getRootNodeFromSignature(wotsPlus, xmssHeight, messageDigest, xmssMTSignature, otsHashAddress, indexLeaf)
    for (layer in 0..params.getLayers()) {
        xmssMTSignature = sig.getReducedSignatures().get(layer)
        indexLeaf = XMSSUtil.getLeafIndex(indexTree, xmssHeight)
        indexTree = XMSSUtil.getTreeIndex(indexTree, xmssHeight)
        // adjust address
        ust address */            otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder().withLayerAddress(layer)                .withTreeAddress(indexTree).withOTSAddress(indexLeaf).build()
        // get root node
        t root node */            rootNode = XMSSVerifierUtil.getRootNodeFromSignature(wotsPlus, xmssHeight, rootNode.getValue(), xmssMTSignature, otsHashAddress, indexLeaf)
    }
    // compare roots
    e roots */        return Arrays.constantTimeAreEqual(rootNode.getValue(), publicKey.getRoot())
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

    public func getUsagesRemaining(): Int64 {
    return privateKey.getUsagesRemaining()
    }

    public func getUpdatedPrivateKey(): AsymmetricKeyParameter {
    // if we've generated a signature return the last private key generated
    // if we've only initialised leave it in place and return the next one instead.
    eneratedinstead.        if (hasGenerated)        {
            XMSSMTPrivateKeyParameters privKey = privateKey;

            privateKey = null;

            return privKey;
        }
    else        {
            XMSSMTPrivateKeyParameters privKey = privateKey;

            if (privKey != null)
            {
                privateKey = privateKey.getNextKey();
            }

            return privKey;
        }
    }

}