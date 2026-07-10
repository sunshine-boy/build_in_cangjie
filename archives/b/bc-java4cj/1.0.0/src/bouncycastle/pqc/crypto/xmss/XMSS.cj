// XMSS.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSS
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::util::Arrays
use std::security
use std::text

class XMSS {

    public func generateKeys() {
    //        /* generate private key */
    //        privateKey = generatePrivateKey(params, prng);
    //        XMSSNode root = privateKey.getBDSState().initialize(privateKey, (OTSHashAddress)new OTSHashAddress.Builder().build());
    //
    //        privateKey = new XMSSPrivateKeyParameters.Builder(params).withIndex(privateKey.getIndex())
    //            .withSecretKeySeed(privateKey.getSecretKeySeed()).withSecretKeyPRF(privateKey.getSecretKeyPRF())
    //            .withPublicSeed(privateKey.getPublicSeed()).withRoot(root.getValue())
    //            .withBDSState(privateKey.getBDSState()).build();
    //        publicKey = new XMSSPublicKeyParameters.Builder(params).withRoot(root.getValue())
    //            .withPublicSeed(getPublicSeed()).build();
    //
    //
    }

    public func generatePrivateKey(params: XMSSParameters, prng: SecureRandom): XMSSPrivateKeyParameters {
    //        int n = params.getDigestSize();
    //        byte[] secretKeySeed = new byte[n];
    //        prng.nextBytes(secretKeySeed);
    //        byte[] secretKeyPRF = new byte[n];
    //        prng.nextBytes(secretKeyPRF);
    //        byte[] publicSeed = new byte[n];
    //        prng.nextBytes(publicSeed);
    //
    //        XMSS xmss = new XMSS(params, prng);
    //
    ////        this.privateKey = xmss.privateKey;
    ////        this.publicKey = xmss.publicKey;
    ////        this.wotsPlus = xmss.wotsPlus;
    ////        this.khf = xmss.khf;
    //
    //        XMSSPrivateKeyParameters privateKey = new XMSSPrivateKeyParameters.Builder(params).withSecretKeySeed(secretKeySeed)
    //            .withSecretKeyPRF(secretKeyPRF).withPublicSeed(publicSeed)
    //            .withBDSState(new BDS(xmss)).build();
    //
    //        return privateKey;
    //
    }

    public func importState(privateKey: XMSSPrivateKeyParameters, publicKey: XMSSPublicKeyParameters) {
    if (!Arrays.areEqual(privateKey.getRoot(), publicKey.getRoot()))        {
            throw new IllegalStateException("root of private key and public key do not match") {
    }
    if (!Arrays.areEqual(privateKey.getPublicSeed(), publicKey.getPublicSeed()))        {
            throw new IllegalStateException("public seed of private key and public key do not match") {
    }
    // import
    import */        this.privateKey = privateKey
    this.publicKey = publicKey
    wotsPlus.importKeys(new byte[params.getTreeDigestSize()], this.privateKey.getPublicSeed())
    }

    public func sign(message: Array<Int8>): Array<Int8> {
    if (message == null)        {
            throw new NullPointerException("message == null") {
    }
    let signer: XMSSSigner = XMSSSigner()
    signer.init(true, privateKey)
    let signature: Array<Int8> = signer.generateSignature(message)
    privateKey = (XMSSPrivateKeyParameters)signer.getUpdatedPrivateKey()
    importState(privateKey, publicKey)
    return signature
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>, publicKey: Array<Int8>): Bool {
    if (message == null)        {
            throw new NullPointerException("message == null") {
    }
    if (signature == null)        {
            throw new NullPointerException("signature == null") {
    }
    if (publicKey == null)        {
            throw new NullPointerException("publicKey == null") {
    }
    let signer: XMSSSigner = XMSSSigner()
    signer.init(false, new XMSSPublicKeyParameters.Builder(getParams()).withPublicKey(publicKey).build())
    return signer.verifySignature(message, signature)
    }

    public func exportPrivateKey(): XMSSPrivateKeyParameters {
    return privateKey
    }

    public func exportPublicKey(): XMSSPublicKeyParameters {
    return publicKey
    }

    public func wotsSign(messageDigest: Array<Int8>, otsHashAddress: OTSHashAddress): WOTSPlusSignature {
    if (messageDigest.size != params.getTreeDigestSize())        {
            throw new IllegalArgumentException("size of messageDigest needs to be equal to size of digest") {
    }
    if (otsHashAddress == null)        {
            throw new NullPointerException("otsHashAddress == null") {
    }
    // (re)initialize WOTS+ instance
    stance */        wotsPlus.importKeys(wotsPlus.getWOTSPlusSecretKey(privateKey.getSecretKeySeed(), otsHashAddress), getPublicSeed())
    // create WOTS+ signature
    nature */        return wotsPlus.sign(messageDigest, otsHashAddress)
    }

    public func getParams(): XMSSParameters {
    return params
    }

    public func getWOTSPlus(): WOTSPlus {
    return wotsPlus
    }

    public func getRoot(): Array<Int8> {
    return privateKey.getRoot()
    }

    public func setRoot(root: Array<Int8>) {
    privateKey = new XMSSPrivateKeyParameters.Builder(params)            .withSecretKeySeed(privateKey.getSecretKeySeed()).withSecretKeyPRF(privateKey.getSecretKeyPRF())            .withPublicSeed(getPublicSeed()).withRoot(root).withBDSState(privateKey.getBDSState()).build()
    publicKey = new XMSSPublicKeyParameters.Builder(params).withRoot(root).withPublicSeed(getPublicSeed())            .build()
    }

    public func getIndex(): Int64 {
    return privateKey.getIndex()
    }

    public func setIndex(index: Int64) {
    privateKey = new XMSSPrivateKeyParameters.Builder(params)            .withSecretKeySeed(privateKey.getSecretKeySeed()).withSecretKeyPRF(privateKey.getSecretKeyPRF())            .withPublicSeed(privateKey.getPublicSeed()).withRoot(privateKey.getRoot())            .withBDSState(privateKey.getBDSState()).build()
    }

    public func getPublicSeed(): Array<Int8> {
    return privateKey.getPublicSeed()
    }

    public func setPublicSeed(publicSeed: Array<Int8>) {
    privateKey = new XMSSPrivateKeyParameters.Builder(params)            .withSecretKeySeed(privateKey.getSecretKeySeed()).withSecretKeyPRF(privateKey.getSecretKeyPRF())            .withPublicSeed(publicSeed).withRoot(getRoot()).withBDSState(privateKey.getBDSState()).build()
    publicKey = new XMSSPublicKeyParameters.Builder(params).withRoot(getRoot()).withPublicSeed(publicSeed)            .build()
    wotsPlus.importKeys(new byte[params.getTreeDigestSize()], publicSeed)
    }

    public func getPrivateKey(): XMSSPrivateKeyParameters {
    return privateKey
    }

}