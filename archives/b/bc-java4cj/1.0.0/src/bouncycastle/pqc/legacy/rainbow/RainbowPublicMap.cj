// RainbowPublicMap.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowPublicMap
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::util::Arrays
use std::security

class RainbowPublicMap {

    public func add_and_reduce(accu: Array<Array<Int16>>): Array<Int16> {
    let m: Int64 = this.params.getM()
    var tmp: Array<Int16>
    let ret: Array<Int16> = Array<Int16>(m)
    for (b in 0..8) {
        let accu_bit: Int64 = pow(2, b).toInt64()
        tmp = new short[m]
        for (i in 0..num_gf_elements) {
            for (j in 0..accu_bit) {
                tmp = cf.addVect(tmp, accu[i + j])
            }
        }
        ret = cf.addVect(ret, cf.multVect((short)accu_bit, tmp))
    }
    return ret
    }

    public func publicMap(pk: RainbowPublicKeyParameters, signature: Array<Int16>): Array<Int16> {
    short[][] accu = compute_accumulator(signature, signature, pk.pk, params.getM())
    return add_and_reduce(accu)
    }

    public func publicMap_cyclic(pk: RainbowPublicKeyParameters, signature: Array<Int16>): Array<Int16> {
    let v1: Int64 = params.getV1()
    let o1: Int64 = params.getO1()
    let o2: Int64 = params.getO2()
    short[][][] tmp
    short[][] accu_l1
    short[][] accu_l2
    short[][] accu = new short[num_gf_elements][o1 + o2]
    let sig_v1: Array<Int16> = Arrays.copyOfRange(signature, 0, v1)
    let sig_o1: Array<Int16> = Arrays.copyOfRange(signature, v1, v1 + o1)
    let sig_o2: Array<Int16> = Arrays.copyOfRange(signature, v1 + o1, signature.size)
    let pk_random: SecureRandom = new RainbowDRBG(pk.pk_seed, pk.getParameters().getHash_algo())
    // layer 1
    / layer 1        tmp = RainbowUtil.generate_random(pk_random, o1, v1, v1, true)
    // l1_Q1
    accu_l1 = compute_accumulator(sig_v1, sig_v1, tmp, o1)
    tmp = RainbowUtil.generate_random(pk_random, o1, v1, o1, false)
    // l1_Q2
    accu_l1 = cf.addMatrix(accu_l1, compute_accumulator(sig_o1, sig_v1, tmp, o1))
    accu_l1 = cf.addMatrix(accu_l1, compute_accumulator(sig_o2, sig_v1, pk.l1_Q3, o1))
    accu_l1 = cf.addMatrix(accu_l1, compute_accumulator(sig_o1, sig_o1, pk.l1_Q5, o1))
    accu_l1 = cf.addMatrix(accu_l1, compute_accumulator(sig_o2, sig_o1, pk.l1_Q6, o1))
    accu_l1 = cf.addMatrix(accu_l1, compute_accumulator(sig_o2, sig_o2, pk.l1_Q9, o1))
    // layer 2
    / layer 2        tmp = RainbowUtil.generate_random(pk_random, o2, v1, v1, true)
    // l2_Q1
    accu_l2 = compute_accumulator(sig_v1, sig_v1, tmp, o2)
    tmp = RainbowUtil.generate_random(pk_random, o2, v1, o1, false)
    // l2_Q2
    accu_l2 = cf.addMatrix(accu_l2, compute_accumulator(sig_o1, sig_v1, tmp, o2))
    tmp = RainbowUtil.generate_random(pk_random, o2, v1, o2, false)
    // l2_Q3
    accu_l2 = cf.addMatrix(accu_l2, compute_accumulator(sig_o2, sig_v1, tmp, o2))
    tmp = RainbowUtil.generate_random(pk_random, o2, o1, o1, true)
    // l2_Q5
    accu_l2 = cf.addMatrix(accu_l2, compute_accumulator(sig_o1, sig_o1, tmp, o2))
    tmp = RainbowUtil.generate_random(pk_random, o2, o1, o2, false)
    // l2_Q6
    accu_l2 = cf.addMatrix(accu_l2, compute_accumulator(sig_o2, sig_o1, tmp, o2))
    accu_l2 = cf.addMatrix(accu_l2, compute_accumulator(sig_o2, sig_o2, pk.l2_Q9, o2))
    for (i in 0..num_gf_elements) {
        accu[i] = Arrays.concatenate(accu_l1[i], accu_l2[i])
    }
    return add_and_reduce(accu)
    }

}