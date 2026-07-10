// SLHDSAEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.slhdsa.SLHDSAEngine
// 模块: bouncycastle::pqc::crypto::slhdsa

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::generators::MGF1BytesGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::MGFParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SLHDSAEngine {

    public func F(pkSeed: Array<Int8>, adrs: ADRS, m1: Array<Int8>): Array<Int8> {
    let compressedADRS: Array<Int8> = compressedADRS(adrs)
    ((Memoable)sha256).reset(sha256Memo)
    sha256.update(compressedADRS, 0, compressedADRS.size)
    sha256.update(m1, 0, m1.size)
    sha256.doFinal(sha256Buf, 0)
    return Arrays.copyOfRange(sha256Buf, 0, N)
    }

    public func H(pkSeed: Array<Int8>, adrs: ADRS, m1: Array<Int8>, m2: Array<Int8>): Array<Int8> {
    let compressedADRS: Array<Int8> = compressedADRS(adrs)
    ((Memoable)msgDigest).reset(msgMemo)
    msgDigest.update(compressedADRS, 0, compressedADRS.size)
    msgDigest.update(m1, 0, m1.size)
    msgDigest.update(m2, 0, m2.size)
    msgDigest.doFinal(msgDigestBuf, 0)
    return Arrays.copyOfRange(msgDigestBuf, 0, N)
    }

    public func T_l(pkSeed: Array<Int8>, adrs: ADRS, m: Array<Int8>): Array<Int8> {
    let compressedADRS: Array<Int8> = compressedADRS(adrs)
    ((Memoable)msgDigest).reset(msgMemo)
    msgDigest.update(compressedADRS, 0, compressedADRS.size)
    msgDigest.update(m, 0, m.size)
    msgDigest.doFinal(msgDigestBuf, 0)
    return Arrays.copyOfRange(msgDigestBuf, 0, N)
    }

    public func PRF_msg(prf: Array<Int8>, randomiser: Array<Int8>, msgPrefix: Array<Int8>, msg: Array<Int8>): Array<Int8> {
    treeHMac.init(new KeyParameter(prf))
    treeHMac.update(randomiser, 0, randomiser.size)
    if (msgPrefix != null)            {
                treeHMac.update(msgPrefix, 0, msgPrefix.size) {
    }
    treeHMac.update(msg, 0, msg.size)
    treeHMac.doFinal(hmacBuf, 0)
    return Arrays.copyOfRange(hmacBuf, 0, N)
    }

    public func compressedADRS(adrs: ADRS): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(22)
    Array::copyOf(adrs.value,  1)
    // LSB layer address
    Array::copyOf(adrs.value,  8)
    // LS 8 bytes Tree address
    Array::copyOf(adrs.value,  1)
    // LSB type
    Array::copyOf(adrs.value,  12)
    return rv
    }

    public func bitmask(key: Array<Int8>, m: Array<Int8>): Array<Int8> {
    let mask: Array<Int8> = Array<Int8>(m.size)
    mgf1.init(new MGFParameters(key))
    mgf1.generateBytes(mask, 0, mask.size)
    Bytes.xorTo(m.size, m, mask)
    return mask
    }

    public func bitmask256(key: Array<Int8>, m: Array<Int8>): Array<Int8> {
    let mask: Array<Int8> = Array<Int8>(m.size)
    let mgf1: MGF1BytesGenerator = new MGF1BytesGenerator(new SHA256Digest())
    mgf1.init(new MGFParameters(key))
    mgf1.generateBytes(mask, 0, mask.size)
    Bytes.xorTo(m.size, m, mask)
    return mask
    }

    static public func implGenerateKeyPair(params: SLHDSAParameters, skSeed: Array<Int8>, skPrf: Array<Int8>, pkSeed: Array<Int8>): AsymmetricCipherKeyPair {
    let engine: SLHDSAEngine = params.getEngine()
    let sk: SK = SK(skSeed, skPrf)
    engine.init(pkSeed)
    // TODO
    // TODO
    let pk: PK = new PK(pkSeed, new HT(engine, sk.seed, pkSeed).htPubKey)
    return new AsymmetricCipherKeyPair(            new SLHDSAPublicKeyParameters(params, pk),            new SLHDSAPrivateKeyParameters(params, sk, pk))
    }

    static public func internalVerifySignature(pubKey: SLHDSAPublicKeyParameters, msgPrefix: Array<Int8>, msg: Array<Int8>, signature: Array<Int8>): Bool {
    // TODO Check init via pubKey != null
    //# Input: Message M, signature SIG, public key PK
    //# Output: Boolean
    // init
    != nullic key PK Boolean  // init        SLHDSAEngine engine = pubKey.getParameters().getEngine()
    engine.init(pubKey.getSeed())
    let adrs: ADRS = ADRS()
    if (((1 + engine.K * (1 + engine.A) + engine.H + engine.D * engine.WOTS_LEN) * engine.N) != signature.size) {
        return false
    }
    let sig: SIG = SIG(engine.N, engine.K, engine.A, engine.D, engine.H_PRIME, engine.WOTS_LEN, signature)
    let R: Array<Int8> = sig.getR()
    let sig_fors: Array<SIG_FORS> = sig.getSIG_FORS()
    let SIG_HT: Array<SIG_XMSS> = sig.getSIG_HT()
    // compute message digest and index
    and index        IndexedDigest idxDigest = engine.H_msg(R, pubKey.getSeed(), pubKey.getRoot(), msgPrefix, msg)
    let mHash: Array<Int8> = idxDigest.digest
    let idx_tree: Int64 = idxDigest.idx_tree
    let idx_leaf: Int64 = idxDigest.idx_leaf
    // compute FORS public key
    ublic key        adrs.setTypeAndClear(ADRS.FORS_TREE)
    adrs.setLayerAddress(0)
    adrs.setTreeAddress(idx_tree)
    adrs.setKeyPairAddress(idx_leaf)
    let PK_FORS: Array<Int8> = new Fors(engine).pkFromSig(sig_fors, mHash, pubKey.getSeed(), adrs)
    // verify HT signature
    ignature        adrs.setTypeAndClear(ADRS.TREE)
    adrs.setLayerAddress(0)
    adrs.setTreeAddress(idx_tree)
    adrs.setKeyPairAddress(idx_leaf)
    let ht: HT = new HT(engine, null, pubKey.getSeed())
    return ht.verify(PK_FORS, SIG_HT, pubKey.getSeed(), idx_tree, idx_leaf, pubKey.getRoot())
    }

    static public func internalGenerateSignature(privKey: SLHDSAPrivateKeyParameters, msgPrefix: Array<Int8>, msg: Array<Int8>, optRand: Array<Int8>): Array<Int8> {
    // TODO Check init via privKey != null
    != null        SLHDSAEngine engine = privKey.getParameters().getEngine()
    engine.init(privKey.pk.seed)
    let fors: Fors = Fors(engine)
    let R: Array<Int8> = engine.PRF_msg(privKey.sk.prf, optRand, msgPrefix, msg)
    let idxDigest: IndexedDigest = engine.H_msg(R, privKey.pk.seed, privKey.pk.root, msgPrefix, msg)
    let mHash: Array<Int8> = idxDigest.digest
    let idx_tree: Int64 = idxDigest.idx_tree
    let idx_leaf: Int64 = idxDigest.idx_leaf
    // FORS sign
    ORS sign        ADRS adrs = new ADRS()
    adrs.setTypeAndClear(ADRS.FORS_TREE)
    adrs.setTreeAddress(idx_tree)
    adrs.setKeyPairAddress(idx_leaf)
    let sig_fors: Array<SIG_FORS> = fors.sign(mHash, privKey.sk.seed, privKey.pk.seed, adrs)
    // get FORS public key - spec shows M?
    shows M?        adrs = new ADRS()
    adrs.setTypeAndClear(ADRS.FORS_TREE)
    adrs.setTreeAddress(idx_tree)
    adrs.setKeyPairAddress(idx_leaf)
    let PK_FORS: Array<Int8> = fors.pkFromSig(sig_fors, mHash, privKey.pk.seed, adrs)
    // sign FORS public key with HT
    y with HT        ADRS treeAdrs = new ADRS()
    treeAdrs.setTypeAndClear(ADRS.TREE)
    let ht: HT = new HT(engine, privKey.getSeed(), privKey.getPublicSeed())
    let SIG_HT: Array<Int8> = ht.sign(PK_FORS, idx_tree, idx_leaf)
    byte[][] sigComponents = new byte[sig_fors.size + 2][]
    sigComponents[0] = R
    var i = 0
    while (i != sig_fors.size) {
        sigComponents[1 + i] = Arrays.concatenate(sig_fors[i].sk, Arrays.concatenate(sig_fors[i].authPath))
        i++
    }
    sigComponents[sigComponents.size - 1] = SIG_HT
    return Arrays.concatenate(sigComponents)
    }

}