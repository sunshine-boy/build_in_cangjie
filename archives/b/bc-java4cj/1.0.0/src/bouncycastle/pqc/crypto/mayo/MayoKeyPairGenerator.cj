// MayoKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mayo.MayoKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::mayo

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::GF16
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use std::security

class MayoKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.p = ((MayoKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    // Retrieve parameters from p.
    from p.        int mVecLimbs = p.getMVecLimbs()
    let m: Int64 = p.getM()
    let v: Int64 = p.getV()
    let o: Int64 = p.getO()
    let oBytes: Int64 = p.getOBytes()
    let p1Limbs: Int64 = p.getP1Limbs()
    let p3Limbs: Int64 = p.getP3Limbs()
    let pkSeedBytes: Int64 = p.getPkSeedBytes()
    let skSeedBytes: Int64 = p.getSkSeedBytes()
    let cpk: Array<Int8> = Array<Int8>(p.getCpkBytes())
    // seed_sk points to csk.
    to csk.        byte[] seed_sk = new byte[p.getCskBytes()]
    // Allocate S = new byte[PK_SEED_BYTES_MAX + O_BYTES_MAX]
    YTES_MAX]        byte[] seed_pk = new byte[pkSeedBytes + oBytes]
    // Allocate P as a long array of size (P1_LIMBS_MAX + P2_LIMBS_MAX)
    // Allocate P3 as a long array of size (O_MAX * O_MAX * M_VEC_LIMBS_MAX), zero-initialized.
    // Generate secret key seed (seed_sk) using a secure random generator.
    // S ← shake256(seed_sk, pk_seed_bytes + O_bytes)
    // o ← Decode_o(S[ param_pk_seed_bytes : param_pk_seed_bytes + O_bytes ])
    // Decode nibbles from S starting at offset param_pk_seed_bytes into O,
    // with expected output length = param_v * param_o.
    // Expand P1 and P2 into the array P using seed_pk.
    // Compute P1 * O + P2 and store the result in P2.
    // GF16Utils.P1TimesO(p, P, O, P2);
    // Here, bsMatRows and bsMatCols are both paramV, and matCols is paramO, triangular=1.
    // Compute P3 = O^T * (P1*O + P2).
    // Here, treat P2 as the bsMat for the multiplication.
    // Dimensions: mat = O (size: paramV x paramO), bsMat = P2 (size: paramV x paramO),
    // and acc (P3) will have dimensions: (paramO x paramO), each entry being an m-vector.
    // Store seed_pk into the public key cpk.
    // Allocate an array for the "upper" part of P3.
    // Compute Upper(P3) and store the result in P3_upper.
    IMBS_MAX)        long[] P = new long[p1Limbs + p.getP2Limbs()];tialized.        long[] P3 = new long[o * o * mVecLimbs];        byte[] O = new byte[v * o];enerator.        random.nextBytes(seed_sk); O_bytes)        SHAKEDigest shake = new SHAKEDigest(256);        shake.update(seed_sk, 0, skSeedBytes);        shake.doFinal(seed_pk, 0, pkSeedBytes + oBytes);_bytes ]) into O,param_o.        GF16.decode(seed_pk, pkSeedBytes, O, 0,  O.size); seed_pk.        Utils.expandP1P2(p, P, seed_pk);lt in P2. O, P2);gular=1.        GF16Utils.mulAddMUpperTriangularMatXMat(mVecLimbs, P, O, P, p1Limbs, v, o);*O + P2).ication.paramO),-vector.        GF16Utils.mulAddMatTransXMMat(mVecLimbs, O, P, p1Limbs, P3, v, o); key cpk.        Array::copyOf(seed_pk,  pkSeedBytes);rt of P3.        long[] P3_upper = new long[p3Limbs];P3_upper.        int mVecsStored = 0;        int omVecLimbs = o * mVecLimbs;        for (int r = 0, rmVecLimbs = 0, romVecLimbs = 0; r < o; r++, romVecLimbs += omVecLimbs, rmVecLimbs += mVecLimbs)        {
            for (int c = r, cmVecLimbs = rmVecLimbs, comVecLimbs = romVecLimbs; c < o; c++, cmVecLimbs += mVecLimbs, comVecLimbs += omVecLimbs)
            {
                // Copy the vector at (r, c) into the output.
                Array::copyOf(P3,  mVecLimbs);

                // If off-diagonal, add (XOR) the vector at (c, r) into the same output vector.
                if (r != c)
                {
                    Nat.xorTo64(mVecLimbs, P3, comVecLimbs + rmVecLimbs, P3_upper, mVecsStored);
                }
                mVecsStored += mVecLimbs;
            }
        }
    // Pack the m-vectors in P3_upper into cpk (after the seed_pk).
    // The number of m-vectors to pack is (param_P3_limbs / m_vec_limbs),
    // and param_m is used as the m value.
    // Securely clear sensitive data.
    seed_pk)._limbs),m value.        Utils.packMVecs(P3_upper, cpk, pkSeedBytes, p3Limbs / mVecLimbs, m);ve data.        Arrays.clear(O);        Arrays.clear(P3);        return new AsymmetricCipherKeyPair(new MayoPublicKeyParameters(p, cpk), new MayoPrivateKeyParameters(p, seed_sk))
    }

}