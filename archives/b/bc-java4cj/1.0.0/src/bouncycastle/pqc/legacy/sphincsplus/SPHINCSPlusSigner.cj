// SPHINCSPlusSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusSigner
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use std::security

class SPHINCSPlusSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                privKey = ((SPHINCSPlusPrivateKeyParameters)((ParametersWithRandom)param).getParameters());
                this.random = ((ParametersWithRandom)param).getRandom();
            }
            else
            {
                privKey = (SPHINCSPlusPrivateKeyParameters) {
        param;
            }
    }
    else        {
            pubKey = (SPHINCSPlusPublicKeyParameters)param;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    //        # Input: Message M, private key SK = (SK.seed, SK.prf, PK.seed, PK.root)
    //        # Output: SPHINCS+ signature SIG
    // init
    // init
    let engine: SPHINCSPlusEngine = privKey.getParameters().getEngine()
    engine.init(privKey.pk.seed)
    // generate randomizer
    andomizer        byte[] optRand = new byte[engine.N]
    if (random != null)        {
            random.nextBytes(optRand) {
    }
    else        {
            Array::copyOf(privKey.pk.seed,  optRand.size);
        }
    let fors: Fors = Fors(engine)
    let R: Array<Int8> = engine.PRF_msg(privKey.sk.prf, optRand, message)
    // compute message digest and index
    and index        IndexedDigest idxDigest = engine.H_msg(R, privKey.pk.seed, privKey.pk.root, message)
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

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    //# Input: Message M, signature SIG, public key PK
    //# Output: Boolean
    // init
    c key PK Boolean  // init        SPHINCSPlusEngine engine = pubKey.getParameters().getEngine()
    engine.init(pubKey.getSeed())
    let adrs: ADRS = ADRS()
    let sig: SIG = SIG(engine.N, engine.K, engine.A, engine.D, engine.H_PRIME, engine.WOTS_LEN, signature)
    let R: Array<Int8> = sig.getR()
    let sig_fors: Array<SIG_FORS> = sig.getSIG_FORS()
    let SIG_HT: Array<SIG_XMSS> = sig.getSIG_HT()
    // compute message digest and index
    and index        IndexedDigest idxDigest = engine.H_msg(R, pubKey.getSeed(), pubKey.getRoot(), message)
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

}