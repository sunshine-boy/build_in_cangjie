// HT.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.HT
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Arrays
use std::collection

class HT {

    public func verify(M: Array<Int8>, sig_ht: Array<SIG_XMSS>, pkSeed: Array<Int8>, idx_tree: Int64, idx_leaf: Int64, PK_HT: Array<Int8>): Bool {
    // init
    // init
    let adrs: ADRS = ADRS()
    // verify
    / verify        SIG_XMSS SIG_tmp = sig_ht[0]
    adrs.setLayerAddress(0)
    adrs.setTreeAddress(idx_tree)
    let node: Array<Int8> = xmss_pkFromSig(idx_leaf, SIG_tmp, M, pkSeed, adrs)
    for (j in 0..engine.D) {
        idx_leaf = (int)(idx_tree & ((1 << engine.H_PRIME) - 1))
        // least significant bits of idx_tree;
        idx_tree >>>= engine.H_PRIME
        // most significant bits of idx_tree;
        SIG_tmp = sig_ht[j]
        adrs.setLayerAddress(j)
        adrs.setTreeAddress(idx_tree)
        node = xmss_pkFromSig(idx_leaf, SIG_tmp, node, pkSeed, adrs)
    }
    return Arrays.areEqual(PK_HT, node)
    }

}