// RainbowKeyComputation.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowKeyComputation
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::util::Arrays
use std::security

class RainbowKeyComputation {

    public func generate_S_and_T(sk_random: SecureRandom) {
    this.s1 = RainbowUtil.generate_random_2d(sk_random, o1, o2)
    this.t1 = RainbowUtil.generate_random_2d(sk_random, v1, o1)
    this.t2 = RainbowUtil.generate_random_2d(sk_random, v1, o2)
    this.t3 = RainbowUtil.generate_random_2d(sk_random, o1, o2)
    }

    public func generate_B1_and_B2(pk_random: SecureRandom) {
    this.l1_Q1 = RainbowUtil.generate_random(pk_random, o1, v1, v1, true)
    this.l1_Q2 = RainbowUtil.generate_random(pk_random, o1, v1, o1, false)
    this.l2_Q1 = RainbowUtil.generate_random(pk_random, o2, v1, v1, true)
    this.l2_Q2 = RainbowUtil.generate_random(pk_random, o2, v1, o1, false)
    this.l2_Q3 = RainbowUtil.generate_random(pk_random, o2, v1, o2, false)
    this.l2_Q5 = RainbowUtil.generate_random(pk_random, o2, o1, o1, true)
    this.l2_Q6 = RainbowUtil.generate_random(pk_random, o2, o1, o2, false)
    }

    public func calculate_t4() {
    short[][] temp = cf.multiplyMatrix(this.t1, this.t3)
    this.t4 = cf.addMatrix(temp, this.t2)
    }

    public func calculate_F_from_Q() {
    // Layer 1
    // F1 = Q1
    Layer 1 F1 = Q1        this.l1_F1 = RainbowUtil.cloneArray(this.l1_Q1)
    // F2 = (Q1 + Q1_trans) * T1 + Q2
    // T1 + Q2        this.l1_F2 = new short[this.o1][][];
    for (k in 0..this.o1) {
        this.l1_F2[k] = cf.addMatrixTranspose(this.l1_Q1[k])
        this.l1_F2[k] = cf.multiplyMatrix(this.l1_F2[k], this.t1)
        this.l1_F2[k] = cf.addMatrix(this.l1_F2[k], this.l1_Q2[k])
    }
    // Layer 2
    / Layer 2        this.l2_F2 = new short[this.o2][][]
    this.l2_F3 = new short[this.o2][][]
    this.l2_F5 = new short[this.o2][][]
    this.l2_F6 = new short[this.o2][][]
    // F1 = Q1
    / F1 = Q1        this.l2_F1 = RainbowUtil.cloneArray(this.l2_Q1)
    for (k in 0..this.o2) {
        // F2 = (Q1 + Q1_trans) * T1 + Q2
        short[][] Q1Q1_t = cf.addMatrixTranspose(this.l2_Q1[k])
        this.l2_F2[k] = cf.multiplyMatrix(Q1Q1_t, this.t1)
        this.l2_F2[k] = cf.addMatrix(this.l2_F2[k], this.l2_Q2[k])
        // F3 = (Q1 + Q1_trans) * T4 + Q2 * T3 + Q3
        Q2 * T3 + Q3            this.l2_F3[k] = cf.multiplyMatrix(Q1Q1_t, this.t4)
        short[][] temp = cf.multiplyMatrix(this.l2_Q2[k], this.t3)
        this.l2_F3[k] = cf.addMatrix(this.l2_F3[k], temp)
        this.l2_F3[k] = cf.addMatrix(this.l2_F3[k], this.l2_Q3[k])
        // F5 = UT( T1_trans * (Q1 * T1 + Q2) + Q5)
        // F6 = T1_trans * (Q1 + Q1_trans) * T4 + T1_trans * Q2 * T3 + T1_trans * Q3 + Q2_trans * T4 + (Q5 + Q5_trans) * T3 + Q6
        //    = T1_trans * F3 + Q2_trans * T4 + (Q5 + Q5_trans) * T3 + Q6
        1 + Q2) + Q5)            temp = cf.multiplyMatrix(this.l2_Q1[k], this.t1);            temp = cf.addMatrix(temp, this.l2_Q2[k]);            short[][] T1_trans = cf.transpose(this.t1);            this.l2_F5[k] = cf.multiplyMatrix(T1_trans, temp);            this.l2_F5[k] = cf.addMatrix(this.l2_F5[k], this.l2_Q5[k]);            this.l2_F5[k] = cf.to_UT(this.l2_F5[k]);ns) * T3 + Q6s) * T3 + Q6            this.l2_F6[k] = cf.multiplyMatrix(T1_trans, this.l2_F3[k]);            temp = cf.multiplyMatrix(cf.transpose(this.l2_Q2[k]), this.t4);            this.l2_F6[k] = cf.addMatrix(this.l2_F6[k], temp);            temp = cf.addMatrixTranspose(this.l2_Q5[k]);            temp = cf.multiplyMatrix(temp, this.t3);            this.l2_F6[k] = cf.addMatrix(this.l2_F6[k], temp);            this.l2_F6[k] = cf.addMatrix(this.l2_F6[k], this.l2_Q6[k])
    }
    }

    public func calculate_Q_from_F() {
    short[][] T1_trans = cf.transpose(this.t1)
    short[][] T2_trans = cf.transpose(this.t2)
    // Layer 1
    // Q1 = F1
    / Layer 1 Q1 = F1        this.l1_Q1 = RainbowUtil.cloneArray(this.l1_F1)
    // Q2 = (F1 + F1_trans) * T1 + F2
    // T1 + F2        this.l1_Q2 = new short[this.o1][][];
    for (k in 0..this.o1) {
        this.l1_Q2[k] = cf.addMatrixTranspose(this.l1_F1[k])
        this.l1_Q2[k] = cf.multiplyMatrix(this.l1_Q2[k], this.t1)
        this.l1_Q2[k] = cf.addMatrix(this.l1_Q2[k], this.l1_F2[k])
    }
    calculate_l1_Q3569(T1_trans, T2_trans)
    // Layer 2
    / Layer 2        this.l2_Q2 = new short[this.o2][][]
    this.l2_Q3 = new short[this.o2][][]
    this.l2_Q5 = new short[this.o2][][]
    this.l2_Q6 = new short[this.o2][][]
    short[][] F1F1_t
    short[][] temp
    // Q1 = F1
    / Q1 = F1        this.l2_Q1 = RainbowUtil.cloneArray(this.l2_F1)
    for (k in 0..this.o2) {
        // Q2 = (F1 + F1_trans) * T1 + F2
        F1F1_t = cf.addMatrixTranspose(this.l2_F1[k])
        this.l2_Q2[k] = cf.multiplyMatrix(F1F1_t, this.t1)
        this.l2_Q2[k] = cf.addMatrix(this.l2_Q2[k], this.l2_F2[k])
        // Q3 = (F1 + F1_trans) * T2 + F2 * T3 + F3
        F2 * T3 + F3            this.l2_Q3[k] = cf.multiplyMatrix(F1F1_t, this.t2)
        temp = cf.multiplyMatrix(this.l2_F2[k], this.t3)
        this.l2_Q3[k] = cf.addMatrix(this.l2_Q3[k], temp)
        this.l2_Q3[k] = cf.addMatrix(this.l2_Q3[k], this.l2_F3[k])
        // Q5 = UT( T1_trans * (F1 * T1 + F2) + F5)
        // Q6 = T1_trans * (F1 + F1_trans) * T2 + T1_trans * F2 * T3 + T1_trans * F3 + F2_trans * T2 + (F5 + F5_trans) * T3 + F6
        //    = T1_trans * Q3 + F2_trans * T2 + (F5 + F5_trans) * T3 + F6
        1 + F2) + F5)            temp = cf.multiplyMatrix(this.l2_F1[k], this.t1);            temp = cf.addMatrix(temp, this.l2_F2[k]);            this.l2_Q5[k] = cf.multiplyMatrix(T1_trans, temp);            this.l2_Q5[k] = cf.addMatrix(this.l2_Q5[k], this.l2_F5[k]);            this.l2_Q5[k] = cf.to_UT(this.l2_Q5[k]);ns) * T3 + F6s) * T3 + F6            this.l2_Q6[k] = cf.multiplyMatrix(T1_trans, this.l2_Q3[k]);            temp = cf.multiplyMatrix(cf.transpose(this.l2_F2[k]), this.t2);            this.l2_Q6[k] = cf.addMatrix(this.l2_Q6[k], temp);            temp = cf.addMatrixTranspose(this.l2_F5[k]);            temp = cf.multiplyMatrix(temp, this.t3);            this.l2_Q6[k] = cf.addMatrix(this.l2_Q6[k], temp);            this.l2_Q6[k] = cf.addMatrix(this.l2_Q6[k], this.l2_F6[k])
    }
    calculate_l2_Q9(T2_trans)
    }

    public func calculate_Q_from_F_cyclic() {
    short[][] T1_trans = cf.transpose(this.t1)
    short[][] T2_trans = cf.transpose(this.t2)
    calculate_l1_Q3569(T1_trans, T2_trans)
    calculate_l2_Q9(T2_trans)
    }

    public func calculate_l1_Q3569(T1_trans: Array<Array<Int16>>, T2_trans: Array<Array<Int16>>) {
    // Layer 1
    Layer 1        this.l1_Q3 = new short[this.o1][][]
    this.l1_Q5 = new short[this.o1][][]
    this.l1_Q6 = new short[this.o1][][]
    this.l1_Q9 = new short[this.o1][][]
    short[][] F2T3
    short[][] temp
    for (k in 0..this.o1) {
        // Q3 = (F1 + F1_trans) * T2 + F2 * T3
        F2T3 = cf.multiplyMatrix(this.l1_F2[k], this.t3)
        this.l1_Q3[k] = cf.addMatrixTranspose(this.l1_F1[k])
        this.l1_Q3[k] = cf.multiplyMatrix(this.l1_Q3[k], this.t2)
        this.l1_Q3[k] = cf.addMatrix(this.l1_Q3[k], F2T3)
        // Q5 = UT( T1_trans * (F1 * T1 + F2))
        // Q6 = T1_trans * (F1 + F1_trans) * T2 + T1_trans * F2 * T3 + F2_trans * T2
        //    = T1_trans * Q3 + F2_trans * T2
        // Q9 = UT( T2_trans * (F1 * T2 + F2 * T3))
        1 * T1 + F2))            this.l1_Q5[k] = cf.multiplyMatrix(this.l1_F1[k], this.t1);            this.l1_Q5[k] = cf.addMatrix(this.l1_Q5[k], this.l1_F2[k]);            this.l1_Q5[k] = cf.multiplyMatrix(T1_trans, this.l1_Q5[k]);            this.l1_Q5[k] = cf.to_UT(this.l1_Q5[k]);F2_trans * T22_trans * T2            temp = cf.multiplyMatrix(cf.transpose(this.l1_F2[k]), this.t2);            this.l1_Q6[k] = cf.multiplyMatrix(T1_trans, this.l1_Q3[k]);            this.l1_Q6[k] = cf.addMatrix(this.l1_Q6[k], temp);2 + F2 * T3))            temp = cf.multiplyMatrix(this.l1_F1[k], this.t2);            this.l1_Q9[k] = cf.addMatrix(temp, F2T3);            this.l1_Q9[k] = cf.multiplyMatrix(T2_trans, this.l1_Q9[k]);            this.l1_Q9[k] = cf.to_UT(this.l1_Q9[k])
    }
    }

    public func calculate_l2_Q9(T2_trans: Array<Array<Int16>>) {
    // Layer 2
    Layer 2        this.l2_Q9 = new short[this.o2][][]
    short[][] temp
    for (k in 0..this.o2) {
        // Q9 = UT( T2_trans * (F1 * T2 + F2 * T3 + F3) + T3_trans * ( F5 * T3 + F6))
        this.l2_Q9[k] = cf.multiplyMatrix(this.l2_F1[k], this.t2)
        temp = cf.multiplyMatrix(this.l2_F2[k], this.t3)
        this.l2_Q9[k] = cf.addMatrix(this.l2_Q9[k], temp)
        this.l2_Q9[k] = cf.addMatrix(this.l2_Q9[k], this.l2_F3[k])
        this.l2_Q9[k] = cf.multiplyMatrix(T2_trans, this.l2_Q9[k])
        temp = cf.multiplyMatrix(this.l2_F5[k], this.t3)
        temp = cf.addMatrix(temp, this.l2_F6[k])
        temp = cf.multiplyMatrix(cf.transpose(this.t3), temp)
        this.l2_Q9[k] = cf.addMatrix(this.l2_Q9[k], temp)
        this.l2_Q9[k] = cf.to_UT(this.l2_Q9[k])
    }
    }

    public func genKeyMaterial() {
    this.sk_seed = new byte[rainbowParams.getLen_skseed()]
    random.nextBytes(sk_seed)
    let sk_random: SecureRandom = new RainbowDRBG(sk_seed, rainbowParams.getHash_algo())
    generate_S_and_T(sk_random)
    // generating l1_F1, l1_F2, l2_F1, l2_F2, l2_F3, l2_F5, l2_F6
    F5, l2_F6        this.l1_F1 = RainbowUtil.generate_random(sk_random, o1, v1, v1, true)
    this.l1_F2 = RainbowUtil.generate_random(sk_random, o1, v1, o1, false)
    this.l2_F1 = RainbowUtil.generate_random(sk_random, o2, v1, v1, true)
    this.l2_F2 = RainbowUtil.generate_random(sk_random, o2, v1, o1, false)
    this.l2_F3 = RainbowUtil.generate_random(sk_random, o2, v1, o2, false)
    this.l2_F5 = RainbowUtil.generate_random(sk_random, o2, o1, o1, true)
    this.l2_F6 = RainbowUtil.generate_random(sk_random, o2, o1, o2, false)
    // calculate the public key
    ublic key        calculate_Q_from_F()
    // t4 = t1 * t3 - t2
    t3 - t2        calculate_t4()
    this.l1_Q1 = cf.obfuscate_l1_polys(this.s1, this.l2_Q1, this.l1_Q1)
    this.l1_Q2 = cf.obfuscate_l1_polys(this.s1, this.l2_Q2, this.l1_Q2)
    this.l1_Q3 = cf.obfuscate_l1_polys(this.s1, this.l2_Q3, this.l1_Q3)
    this.l1_Q5 = cf.obfuscate_l1_polys(this.s1, this.l2_Q5, this.l1_Q5)
    this.l1_Q6 = cf.obfuscate_l1_polys(this.s1, this.l2_Q6, this.l1_Q6)
    this.l1_Q9 = cf.obfuscate_l1_polys(this.s1, this.l2_Q9, this.l1_Q9)
    }

    public func genPrivateKeyMaterial_cyclic() {
    let sk_random: SecureRandom = new RainbowDRBG(sk_seed, rainbowParams.getHash_algo())
    let pk_random: SecureRandom = new RainbowDRBG(pk_seed, rainbowParams.getHash_algo())
    generate_S_and_T(sk_random)
    // t4 = t1 * t3 - t2
    t3 - t2        calculate_t4()
    // generating l1_Q1, l1_Q2, l2_Q1, l2_Q2, l2_Q3, l2_Q5, l2_Q6
    Q5, l2_Q6        generate_B1_and_B2(pk_random)
    this.l1_Q1 = cf.obfuscate_l1_polys(this.s1, this.l2_Q1, this.l1_Q1)
    this.l1_Q2 = cf.obfuscate_l1_polys(this.s1, this.l2_Q2, this.l1_Q2)
    // calculate the rest parts of secret key from Qs and S,T
    and S,T        calculate_F_from_Q()
    }

    public func genKeyMaterial_cyclic() {
    this.sk_seed = new byte[rainbowParams.getLen_skseed()]
    random.nextBytes(sk_seed)
    this.pk_seed = new byte[rainbowParams.getLen_pkseed()]
    random.nextBytes(pk_seed)
    genPrivateKeyMaterial_cyclic()
    // calculate the rest parts of public key: l1_Q3, l1_Q5, l1_Q6, l1_Q9, l2_Q9
    Q9, l2_Q9        calculate_Q_from_F_cyclic()
    this.l1_Q3 = cf.obfuscate_l1_polys(this.s1, this.l2_Q3, this.l1_Q3)
    this.l1_Q5 = cf.obfuscate_l1_polys(this.s1, this.l2_Q5, this.l1_Q5)
    this.l1_Q6 = cf.obfuscate_l1_polys(this.s1, this.l2_Q6, this.l1_Q6)
    this.l1_Q9 = cf.obfuscate_l1_polys(this.s1, this.l2_Q9, this.l1_Q9)
    }

    public func genKeyPairClassical(): AsymmetricCipherKeyPair {
    genKeyMaterial()
    let pubKey: RainbowPublicKeyParameters = RainbowPublicKeyParameters(this.rainbowParams,            this.l1_Q1, this.l1_Q2, this.l1_Q3, this.l1_Q5, this.l1_Q6, this.l1_Q9,            this.l2_Q1, this.l2_Q2, this.l2_Q3, this.l2_Q5, this.l2_Q6, this.l2_Q9)
    let privKey: RainbowPrivateKeyParameters = new RainbowPrivateKeyParameters(this.rainbowParams,            this.sk_seed, this.s1, this.t1, this.t3, this.t4, this.l1_F1, this.l1_F2,            this.l2_F1, this.l2_F2, this.l2_F3, this.l2_F5, this.l2_F6, pubKey.getEncoded())
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func genKeyPairCircumzenithal(): AsymmetricCipherKeyPair {
    genKeyMaterial_cyclic()
    let pubKey: RainbowPublicKeyParameters = RainbowPublicKeyParameters(this.rainbowParams,            this.pk_seed, this.l1_Q3, this.l1_Q5, this.l1_Q6, this.l1_Q9, this.l2_Q9)
    let privKey: RainbowPrivateKeyParameters = new RainbowPrivateKeyParameters(this.rainbowParams,            this.sk_seed, this.s1, this.t1, this.t3, this.t4, this.l1_F1, this.l1_F2,            this.l2_F1, this.l2_F2, this.l2_F3, this.l2_F5, this.l2_F6, pubKey. getEncoded())
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func genKeyPairCompressed(): AsymmetricCipherKeyPair {
    genKeyMaterial_cyclic()
    let pubKey: RainbowPublicKeyParameters = RainbowPublicKeyParameters(this.rainbowParams,            this.pk_seed, this.l1_Q3, this.l1_Q5, this.l1_Q6, this.l1_Q9, this.l2_Q9)
    let privKey: RainbowPrivateKeyParameters = new RainbowPrivateKeyParameters(this.rainbowParams,            this.pk_seed, this.sk_seed, pubKey.getEncoded())
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

}