// Fors.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.slhdsa.Fors
// 模块: bouncycastle::crypto::signers::slhdsa

use bouncycastle::util::Arrays
use std::collection
use std::math

class Fors {

    public func sign(md: Array<Int8>, skSeed: Array<Int8>, pkSeed: Array<Int8>, paramAdrs: ADRS): Array<SIG_FORS> {
    let adrs: ADRS = ADRS(paramAdrs)
    //        int[] idxs = message_to_idxs(md, engine.K, engine.A);
    let idxs: Array<Int64> = base2B(md, engine.A, engine.K)
    let sig_fors: Array<SIG_FORS> = Array<SIG_FORS>(engine.K)
    // compute signature elements
    s        for (int i = 0; i < engine.K; i++)        {
// get next index
            int idx = idxs[i];
// pick private key element
            adrs.setTypeAndClear(ADRS.FORS_PRF);
            adrs.setKeyPairAddress(paramAdrs.getKeyPairAddress());
            adrs.setTreeHeight(0);
            adrs.setTreeIndex((i << engine.A) + idx);

            byte[] sk = engine.PRF(pkSeed, skSeed, adrs);

            adrs.changeType(ADRS.FORS_TREE);

            byte[][] authPath = new byte[engine.A][];
// compute auth path
            for (int j = 0; j < engine.A; j++)
            {
                int s = (idx >>> j) ^ 1;
                authPath[j] = treehash(skSeed, (i << engine.A) + (s << j), j, pkSeed, adrs);
            }
            sig_fors[i] = new SIG_FORS(sk, authPath);
        }
    return sig_fors
    }

    public func pkFromSig(sig_fors: Array<SIG_FORS>, message: Array<Int8>, pkSeed: Array<Int8>, adrs: ADRS): Array<Int8> {
    byte[][] node = new byte[2][]
    byte[][] root = new byte[engine.K][]
    //        int[] idxs = message_to_idxs(message, engine.K, engine.A);
    let idxs: Array<Int64> = base2B(message, engine.A, engine.K)
    // compute roots
    te roots        for (int i = 0; i < engine.K; i++)        {
            // get next index
            int idx = idxs[i];
            // compute leaf
            byte[] sk = sig_fors[i].getSK();
            adrs.setTreeHeight(0);
            adrs.setTreeIndex((i << engine.A) + idx);
            node[0] = engine.F(pkSeed, adrs, sk);
            // compute root from leaf and AUTH
            byte[][] authPath = sig_fors[i].getAuthPath();

            adrs.setTreeIndex((i << engine.A) + idx);
            for (int j = 0; j < engine.A; j++)
            {
                adrs.setTreeHeight(j + 1);
                if ((idx & (1 << j)) == 0)
                {
                    adrs.setTreeIndex(adrs.getTreeIndex() / 2);
                    node[1] = engine.H(pkSeed, adrs, node[0], authPath[j]);
                }
                else
                {
                    adrs.setTreeIndex((adrs.getTreeIndex() - 1) / 2);
                    node[1] = engine.H(pkSeed, adrs, authPath[j], node[0]);
                }
                node[0] = node[1];
            }
            root[i] = node[0];
        }
    let forspkADRS: ADRS = ADRS(adrs)
    // copy address to create FTS public key address
    forspkADRS.setTypeAndClear(ADRS.FORS_PK)
    forspkADRS.setKeyPairAddress(adrs.getKeyPairAddress())
    return engine.T_l(pkSeed, forspkADRS, Arrays.concatenate(root))
    }

}