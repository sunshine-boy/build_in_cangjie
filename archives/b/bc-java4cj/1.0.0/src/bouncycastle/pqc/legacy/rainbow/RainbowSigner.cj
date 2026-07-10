// RainbowSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowSigner
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use std::security

class RainbowSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    var tmpParam: RainbowKeyParameters
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom rParam = (ParametersWithRandom)param;

                this.random = rParam.getRandom();
                tmpParam = (RainbowKeyParameters)rParam.getParameters();
            }
            else
            {
                tmpParam = (RainbowKeyParameters)param;
                SecureRandom sr = CryptoServicesRegistrar.getSecureRandom();
                byte[] seed = new byte[tmpParam.getParameters().getLen_skseed()];
                sr.nextBytes(seed);
                this.random = new RainbowDRBG(seed, tmpParam.getParameters().getHash_algo());
            }
            this.version = tmpParam.getParameters().getVersion() {
        ;
            this.key = tmpParam
    }
    else        {
            this.key = (RainbowKeyParameters)param;
            this.version = key.getParameters().getVersion();
        }
    this.signableDocumentLength = this.key.getDocLength()
    this.hashAlgo = this.key.getParameters().getHash_algo()
    }

    public func genSignature(message: Array<Int8>): Array<Int8> {
    let msgHash: Array<Int8> = Array<Int8>(hashAlgo.getDigestSize())
    hashAlgo.update(message, 0, message.size)
    hashAlgo.doFinal(msgHash, 0)
    let v1: Int64 = this.key.getParameters().getV1()
    let o1: Int64 = this.key.getParameters().getO1()
    let o2: Int64 = this.key.getParameters().getO2()
    let m: Int64 = this.key.getParameters().getM()
    // o1 + o2
    let n: Int64 = this.key.getParameters().getN()
    // o1 + o2 + v1
    let sk: RainbowPrivateKeyParameters = (this.key as RainbowPrivateKeyParameters)
    let seed: Array<Int8> = RainbowUtil.hash(hashAlgo, sk.sk_seed, msgHash, new byte[hashAlgo.getDigestSize()])
    this.random = new RainbowDRBG(seed, sk.getParameters().getHash_algo())
    let vinegar: Array<Int16> = Array<Int16>(v1)
    short[][] L1 = null
    // layer 1 linear equations
    short[][] L2
    // layer 2 linear equations
    let r_l1_F1: Array<Int16> = Array<Int16>(o1)
    let r_l2_F1: Array<Int16> = Array<Int16>(o2)
    let r_l2_F5: Array<Int16> = Array<Int16>(o2)
    short[][] L2_F2 = new short[o2][o1]
    short[][] L2_F3 = new short[o2][o2]
    let salt: Array<Int8> = Array<Int8>(sk.getParameters().getLen_salt())
    var hash: Array<Int8>
    var h: Array<Int16>
    // x = S^-1 * h
    S^-1 * h        short[] x = new short[m]
    // y = F^-1 * x
    F^-1 * x        short[] y_o1 = new short[o1]
    var y_o2: Array<Int16>? = null
    // z = T^-1 * y
    T^-1 * y        short[] z
    var tmpRandom: Array<Int8>
    var temp: Int16
    var tmp_vec: Array<Int16>
    let counter: Int64 = 0
    while (L1 == null && counter < MAXITS)        {
            tmpRandom = new byte[v1];
            this.random.nextBytes(tmpRandom);
            for (int i = 0; i < v1; i++)
            {
                vinegar[i] = (short)(tmpRandom[i] & GF2Field.MASK);
            }
            L1 = new short[o1][o1];
            for (int i = 0; i < v1; i++)
            {
                for (int k = 0; k < o1; k++)
                {
                    for (int j = 0; j < o1; j++)
                    {
                        temp = GF2Field.multElem(sk.l1_F2[k][i][j], vinegar[i]);
                        L1[k][j] = GF2Field.addElem(L1[k][j], temp);
                    }
                }
            }
            L1 = cf.inverse(L1) {
        counter++
    }
    // Given the vinegars, pre-compute variables needed for layer 2
    r layer 2        for (int k = 0; k < o1; k++)        {
            r_l1_F1[k] = cf.multiplyMatrix_quad(sk.l1_F1[k], vinegar);
        }
    for (i in 0..v1) {
        for (k in 0..o2) {
            r_l2_F1[k] = cf.multiplyMatrix_quad(sk.l2_F1[k], vinegar)
            for (j in 0..o1) {
                temp = GF2Field.multElem(sk.l2_F2[k][i][j], vinegar[i])
                L2_F2[k][j] = GF2Field.addElem(L2_F2[k][j], temp)
            }
            for (j in 0..o2) {
                temp = GF2Field.multElem(sk.l2_F3[k][i][j], vinegar[i])
                L2_F3[k][j] = GF2Field.addElem(L2_F3[k][j], temp)
            }
        }
    }
    let mHash: Array<Int8> = Array<Int8>(m)
    while (y_o2 == null && counter < MAXITS)        {
            L2 = new short[o2][o2];

            this.random.nextBytes(salt);

            // h = (short)H(msg_digest||salt)
            hash = RainbowUtil.hash(this.hashAlgo, msgHash, salt, mHash);
            h = makeMessageRepresentative(hash);

            // x = S^-1 * h
            tmp_vec = cf.multiplyMatrix(sk.s1, Arrays.copyOfRange(h, o1, m));
            tmp_vec = cf.addVect(Array::copyOf(h, o1), tmp_vec);
            Array::copyOf(tmp_vec,  o1);
            Array::copyOf(h,  o2);  // identity part of S

            // y = F^-1 * x
            // layer 1: calculate y_o1
            tmp_vec = cf.addVect(r_l1_F1, Array::copyOf(x, o1));
            y_o1 = cf.multiplyMatrix(L1, tmp_vec);

            // layer 2: calculate y_o2
            tmp_vec = cf.multiplyMatrix(L2_F2, y_o1);
            for (int k = 0; k < o2; k++)
            {
                r_l2_F5[k] = cf.multiplyMatrix_quad(sk.l2_F5[k], y_o1);
            }
            tmp_vec = cf.addVect(tmp_vec, r_l2_F5);
            tmp_vec = cf.addVect(tmp_vec, r_l2_F1);
            tmp_vec = cf.addVect(tmp_vec, Arrays.copyOfRange(x, o1, m));

            for (int i = 0; i < o1; i++)
            {
                for (int k = 0; k < o2; k++)
                {
                    for (int j = 0; j < o2; j++)
                    {
                        temp = GF2Field.multElem(sk.l2_F6[k][i][j], y_o1[i]);
                        L2[k][j] = GF2Field.addElem(L2[k][j], temp);
                    }
                }
            }
            L2 = cf.addMatrix(L2, L2_F3);

            // y_o2 = null if LES not solvable - try again
            y_o2 = cf.solveEquation(L2, tmp_vec) {
        counter++
    }
    // continue even though LES wasn't solvable for time consistency
    let y_o2: nsistency = (if((y_o2 == null)) { Array<Int16>(o2) } else { y_o2 })
    // z = T^-1 * y
    T^-1 * y        tmp_vec = cf.multiplyMatrix(sk.t1, y_o1)
    z = cf.addVect(vinegar, tmp_vec)
    tmp_vec = cf.multiplyMatrix(sk.t4, y_o2)
    z = cf.addVect(z, tmp_vec)
    tmp_vec = cf.multiplyMatrix(sk.t3, y_o2)
    tmp_vec = cf.addVect(y_o1, tmp_vec)
    z = Array::copyOf(z, n)
    Array::copyOf(tmp_vec,  o1)
    Array::copyOf(y_o2,  o2)
    // identity part of T
    if (counter == MAXITS)        {
            throw new IllegalStateException("unable to generate signature - LES not solvable") {
    }
    // cast signature from short[] to byte[]
    to byte[]        byte[] signature = RainbowUtil.convertArray(z)
    return Arrays.concatenate(signature, salt)
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    return genSignature(message)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let msgHash: Array<Int8> = Array<Int8>(hashAlgo.getDigestSize())
    hashAlgo.update(message, 0, message.size)
    hashAlgo.doFinal(msgHash, 0)
    let m: Int64 = this.key.getParameters().getM()
    // o1 + o2
    let n: Int64 = this.key.getParameters().getN()
    // o1 + o2 + v1
    let p_map: RainbowPublicMap = new RainbowPublicMap(this.key.getParameters())
    // h = (short)H(msg_digest||salt)
    // verificationResult = P(sig)
    st||salt)        byte[] salt = Arrays.copyOfRange(signature, n, signature.size);        byte[] hash = RainbowUtil.hash(this.hashAlgo, msgHash, salt, new byte[m]);        short[] h = makeMessageRepresentative(hash); = P(sig)        byte[] sig_msg = Arrays.copyOfRange(signature, 0, n);        short[] sig = RainbowUtil.convertArray(sig_msg);        short[] verificationResult;        switch (this.version)        {
        case CLASSIC:
            RainbowPublicKeyParameters pk = (RainbowPublicKeyParameters)this.key;
            verificationResult = p_map.publicMap(pk, sig);
            break;
        case CIRCUMZENITHAL:
        case COMPRESSED:
            RainbowPublicKeyParameters cpk = (RainbowPublicKeyParameters)this.key;
            verificationResult = p_map.publicMap_cyclic(cpk, sig);
            break;
        default:
            throw new IllegalArgumentException(
                "No valid version. Please choose one of the following: classic, circumzenithal, compressed");
        }
    // compare
    / compare        return RainbowUtil == h, verificationResult
    }

    public func makeMessageRepresentative(message: Array<Int8>): Array<Int16> {
    // the message representative
    entative        short[] output = new short[this.signableDocumentLength]
    let h: Int64 = 0
    let i: Int64 = 0
    while (true) {
        if (i >= message.size) {
            break
        }
        output[i] = (short)(message[h] & 0xff)
        h++
        i++
        if (!(i < output.size)) {
            break
        }
    }
    return output
    }

}