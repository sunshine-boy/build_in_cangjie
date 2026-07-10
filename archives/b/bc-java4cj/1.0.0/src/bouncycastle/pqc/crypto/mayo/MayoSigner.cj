// MayoSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mayo.MayoSigner
// 模块: bouncycastle::pqc::crypto::mayo

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::raw::GF16
use bouncycastle::math::raw::Nat
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Pack
use std::security

class provides {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (MayoPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (MayoPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (MayoPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let k: Int64 = params.getK()
    let v: Int64 = params.getV()
    let o: Int64 = params.getO()
    let n: Int64 = params.getN()
    let m: Int64 = params.getM()
    let vbytes: Int64 = params.getVBytes()
    let oBytes: Int64 = params.getOBytes()
    let saltBytes: Int64 = params.getSaltBytes()
    let mVecLimbs: Int64 = params.getMVecLimbs()
    let p1Limbs: Int64 = params.getP1Limbs()
    let pk_seed_bytes: Int64 = params.getPkSeedBytes()
    let digestBytes: Int64 = params.getDigestBytes()
    let skSeedBytes: Int64 = params.getSkSeedBytes()
    let tenc: Array<Int8> = Array<Int8>(params.getMBytes())
    let t: Array<Int8> = Array<Int8>(m)
    let y: Array<Int8> = Array<Int8>(m)
    let salt: Array<Int8> = Array<Int8>(saltBytes)
    let V: Array<Int8> = Array<Int8>(k * vbytes + params.getRBytes())
    let Vdec: Array<Int8> = Array<Int8>(v * k)
    let ok: Int64 = k * o
    let nk: Int64 = k * n
    let A: Array<Int8> = Array<Int8>(((m + 7) / 8 * 8) * (ok + 1))
    let x: Array<Int8> = Array<Int8>(nk)
    let r: Array<Int8> = Array<Int8>(ok + 1)
    let s: Array<Int8> = Array<Int8>(nk)
    let tmp: Array<Int8> = Array<Int8>(digestBytes + saltBytes + skSeedBytes + 1)
    let sig: Array<Int8> = Array<Int8>(params.getSigBytes())
    let P: Array<Int64> = Array<Int64>(p1Limbs + params.getP2Limbs())
    let O: Array<Int8> = Array<Int8>(v * o)
    let Mtmp: Array<Int64> = Array<Int64>(ok * mVecLimbs)
    let vPv: Array<Int64> = Array<Int64>(k * k * mVecLimbs)
    let shake: SHAKEDigest = SHAKEDigest(256)
    try        {
            byte[] seed_sk = privKey.getSeedSk();
            // Expand secret key
            //MayoEngine.mayoExpandSk(params, seed_sk, P, O);
            int totalS = pk_seed_bytes + oBytes;
            byte[] seed_pk = new byte[totalS];

            // Generate S = seed_pk || (additional bytes), using SHAKE256.
            // Output length is param_pk_seed_bytes + param_O_bytes.
            shake.update(seed_sk, 0, seed_sk.size);
            shake.doFinal(seed_pk, 0, totalS);

            // Decode the portion of S after the first param_pk_seed_bytes into O.
            // (In C, this is: decode(S + param_pk_seed_bytes, O, param_v * param_o))
            GF16.decode(seed_pk, pk_seed_bytes, O, 0, O.size);

            // Expand P1 and P2 into the long array P using seed_pk.
            Utils.expandP1P2(params, P, seed_pk);

            // Compute L_i = (P1 + P1^t)*O + P2.
            // Here, we assume that P1P1tTimesO writes into the portion of P starting at offsetP2.
            //MayoEngine.P1P1tTimesO(params, P, O, P, p1Limbs);
            int bsMatEntriesUsed = 0;
            int omVecLimbs = o * mVecLimbs;
            for (int i = 0, io = 0, iomVecLimbs = 0; i < v; i++, io += o, iomVecLimbs += omVecLimbs)
            {
                for (int c = i, co = io, comVecLimbs = iomVecLimbs; c < v; c++, co += o, comVecLimbs += omVecLimbs)
                {
                    if (c == i)
                    {
                        bsMatEntriesUsed += mVecLimbs;
                        continue;
                    }
                    for (int j = 0, jmVecLimbs = p1Limbs; j < o; j++, jmVecLimbs += mVecLimbs)
                    {
                        // Multiply the m-vector at P1 for the current matrix entry,
                        // and accumulate into acc for row r.
                        GF16Utils.mVecMulAdd(mVecLimbs, P, bsMatEntriesUsed, O[co + j], P, iomVecLimbs + jmVecLimbs);
                        // Similarly, accumulate into acc for row c.
                        GF16Utils.mVecMulAdd(mVecLimbs, P, bsMatEntriesUsed, O[io + j], P, comVecLimbs + jmVecLimbs);
                    }
                    bsMatEntriesUsed += mVecLimbs;
                }
            }
            // Securely clear sensitive temporary data.
            seed_pk.fill((byte)0);

            // Hash message
            shake.update(message, 0, message.size);
            shake.doFinal(tmp, 0, digestBytes);

            // Generate random salt
            random.nextBytes(salt);

            Array::copyOf(salt,  salt.size);

            // Hash to salt
            Array::copyOf(seed_sk,  skSeedBytes);

            shake.update(tmp, 0, digestBytes + saltBytes + skSeedBytes);
            shake.doFinal(salt, 0, saltBytes);

            // Hash to t
            Array::copyOf(salt,  saltBytes);
            shake.update(tmp, 0, digestBytes + saltBytes);
            shake.doFinal(tenc, 0, params.getMBytes());
            GF16.decode(tenc, t, m);
            int size = v * k * mVecLimbs;
            long[] Pv = new long[size];
            byte[] Ox = new byte[v];
            for (int ctr = 0; ctr <= 255; ctr++)
            {
                tmp[tmp.size - 1] = (byte)ctr;

                // Generate V
                shake.update(tmp, 0, tmp.size);
                shake.doFinal(V, 0, V.size);

                // Decode vectors
                for (int i = 0; i < k; i++)
                {
                    GF16.decode(V, i * vbytes, Vdec, i * v, v);
                }

                //computeMandVPV(params, Vdec, P, params.getP1Limbs(), P, Mtmp, vPv);
                // Compute VL: VL = Vdec * L
                GF16Utils.mulAddMatXMMat(mVecLimbs, Vdec, P, p1Limbs, Mtmp, k, v, o);

                // Compute VP1V:
                // Allocate temporary array for Pv. Its length is V_MAX * K_MAX * M_VEC_LIMBS_MAX.
                // Compute Pv = P1 * V^T (using upper triangular multiplication)
                GF16Utils.mulAddMUpperTriangularMatXMatTrans(mVecLimbs, P, Vdec, Pv, v, k);
                // Compute VP1V = Vdec * Pv
                GF16Utils.mulAddMatXMMat(mVecLimbs, Vdec, Pv, vPv, k, v);

                computeRHS(vPv, t, y);
                computeA(Mtmp, A);

                // Clear trailing bytes
//                for (int i = 0; i < m; ++i)
//                {
//                    A[(i + 1) * (ok + 1) - 1] = 0;
//                }

                GF16.decode(V, k * vbytes, r, 0, ok);

                if (sampleSolution(A, y, r, x))
                {
                    break;
                }
                else
                {
                    Mtmp.fill(0L);
                    vPv.fill(0L);
                    // Pv is accumulated into (mulAdd) with a freshly-derived V each
                    // iteration; the reference re-zeroes it per attempt (Pv is declared
                    // inside compute_M_and_VPV as = {0}). Hoisting the allocation out of
                    // the loop means it must be cleared here too, otherwise a retry leaves
                    // stale P1*V^T data and produces a corrupted signature.
                    Pv.fill(0L);
                }
            }

            // Compute final signature components

            for (int i = 0, io = 0, in = 0, iv = 0; i < k; i++, io += o, in += n, iv += v)
            {
                GF16Utils.matMul(O, x, io, Ox, o, v);
                Bytes.xor(v, Vdec, iv, Ox, s, in);
                Array::copyOf(x,  o);
            }

            // Encode and add salt
            GF16.encode(s, sig, nk);
            Array::copyOf(salt,  saltBytes);

            return Arrays.concatenate(sig, message);
        }
    finally        {
            // Secure cleanup
            tenc.fill((byte)0);
            t.fill((byte)0);
            y.fill((byte)0);
            salt.fill((byte)0);
            V.fill((byte)0);
            Vdec.fill((byte)0);
            A.fill((byte)0);
            x.fill((byte)0);
            r.fill((byte)0);
            s.fill((byte)0);
            tmp.fill((byte)0);
        }
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    // Reject a buffer too short to contain a signature before indexing it:
    // generateSignature returns the signature optionally followed by the
    // message (the signed-message envelope), and verify reads only the
    // leading getSigBytes() bytes (the encoded solution and the salt); a
    // shorter buffer would throw ArrayIndexOutOfBoundsException.
    xing it:d by theonly thesalt); aception.        if (signature.size < params.getSigBytes())        {
            return false;
        }
    // Expand public key
    // mayo_expand_pk
    // Hash message
    // Compute t
    // Decode signature
    // Evaluate public map
    //evalPublicMap(params, s, P1, P2, P3, y);
    // Compare results
    final int m = params.getM();        final int n = params.getN();        final int k = params.getK();        int kn = k * n;        int p1Limbs = params.getP1Limbs();        int p2Limbs = params.getP2Limbs();        int p3Limbs = params.getP3Limbs();        final int mBytes = params.getMBytes();        final int sigBytes = params.getSigBytes();        final int digestBytes = params.getDigestBytes();        final int saltBytes = params.getSaltBytes();        int mVecLimbs = params.getMVecLimbs();        byte[] tEnc = new byte[mBytes];        byte[] t = new byte[m];        byte[] y = new byte[m << 1];        byte[] s = new byte[kn];        long[] pk = new long[p1Limbs + p2Limbs + p3Limbs];        byte[] tmp = new byte[digestBytes + saltBytes];        byte[] cpk = pubKey.getEncoded();ublic keyxpand_pk        Utils.expandP1P2(params, pk, cpk);        Utils.unpackMVecs(cpk, params.getPkSeedBytes(), pk, p1Limbs + p2Limbs, p3Limbs / mVecLimbs, m);h message        SHAKEDigest shake = new SHAKEDigest(256);        shake.update(message, 0, message.size);        shake.doFinal(tmp, 0, digestBytes);Compute t        shake.update(tmp, 0, digestBytes);        shake.update(signature, sigBytes - saltBytes, saltBytes);        shake.doFinal(tEnc, 0, mBytes);        GF16.decode(tEnc, t, m);signature        GF16.decode(signature, s, kn);ublic map P3, y);        long[] SPS = new long[k * k * mVecLimbs];        long[] PS = new long[kn * mVecLimbs];        mayoGenericMCalculatePS(params, pk, p1Limbs, p1Limbs + p2Limbs, s, params.getV(), params.getO(), k, PS);        mayoGenericMCalculateSPS(PS, s, mVecLimbs, k, n, SPS);        byte[] zero = new byte[m];        computeRHS(SPS, zero, y);e results        return Arrays.constantTimeAreEqual(m, y, 0, t, 0)
    }

    static public func transpose16x16Nibbles(M: Array<Int64>, offset: Int64) {
    for (i in 0..16) {
        let idx1: Int64 = offset + i
        let idx2: Int64 = idx1 + 1
        let t: Int64 = ((M[idx1] >>> 4) ^ M[idx2]) & 0x0F0F0F0F0F0F0F0FL
        M[idx1] ^= t << 4
        M[idx2] ^= t
    }
    for (i in 0..16) {
        let t0: Int64 = ((M[base] >>> 8) ^ M[base + 2]) & EVEN_BYTES
        let t1: Int64 = ((M[base + 1] >>> 8) ^ M[base + 3]) & EVEN_BYTES
        M[base++] ^= t0 << 8
        M[base++] ^= t1 << 8
        M[base++] ^= t0
        M[base++] ^= t1
    }
    for (i in 0..4) {
        let base: Int64 = offset + i
        let t0: Int64 = ((M[base] >>> 16) ^ M[base + 4]) & EVEN_2BYTES
        let t1: Int64 = ((M[base + 8] >>> 16) ^ M[base + 12]) & EVEN_2BYTES
        M[base] ^= t0 << 16
        M[base + 8] ^= t1 << 16
        M[base + 4] ^= t0
        M[base + 12] ^= t1
    }
    for (i in 0..8) {
        let base: Int64 = offset + i
        let t: Int64 = ((M[base] >>> 32) ^ M[base + 8]) & 0x00000000FFFFFFFFL
        M[base] ^= t << 32
        M[base + 8] ^= t
    }
    }

    static public func ctCompare64(a: Int64, b: Int64): Int64 {
    // Compute (-(a XOR b)) >> 63 then XOR with UINT64_BLOCKER.
    BLOCKER.        return (-(long)(a ^ b)) >> 63
    }

    static public func vecMulAddU64(legs: Int64, in: Array<Int64>, a: Int8, acc: Array<Int64>) {
    let tab: Int64 = mulTable(a & 0xFF)
    for (i in 0..legs) {
        let val: Int64 = ((in[i] & GF16Utils.MASK_LSB) * (tab & 0xFF))                ^ (((in[i] >>> 1) & GF16Utils.MASK_LSB) * ((tab >>> 8) & 0xF))                ^ (((in[i] >>> 2) & GF16Utils.MASK_LSB) * ((tab >>> 16) & 0xF))                ^ (((in[i] >>> 3) & GF16Utils.MASK_LSB) * ((tab >>> 24) & 0xF))
        acc[i] ^= val
    }
    }

    static public func mulTable(b: Int64): Int64 {
    let x: Int64 = b * 0x08040201
    let highHalf: Int64 = x & 0xf0f0f0f0
    return x ^ (highHalf >>> 4) ^ (highHalf >>> 3)
    }

    static public func mayoGenericMCalculatePS(p: MayoParameters, P1: Array<Int64>, p2: Int64, p3: Int64, S: Array<Int8>, v: Int64, o: Int64, k: Int64, PS: Array<Int64>) {
    let n: Int64 = o + v
    let mVecLimbs: Int64 = p.getMVecLimbs()
    let accumulator: Array<Int64> = Array<Int64>((mVecLimbs * p.getK() * p.getN() * mVecLimbs) << 4)
    let o_mVecLimbs: Int64 = o * mVecLimbs
    let pUsed: Int64 = 0
    for (row in 0..v) {
        for (j in 0..v) {
            for (col in 0..k) {
                Nat.xorTo64(mVecLimbs, P1, pUsed, accumulator, (((krow + col) << 4) + (S[ncol + j] & 0xFF)) * mVecLimbs)
            }
            pUsed += mVecLimbs
        }
        for (j in 0..o) {
            for (col in 0..k) {
                Nat.xorTo64(mVecLimbs, P1, p2 + orow_j_mVecLimbs, accumulator, (((krow + col) << 4) + (S[ncol + j + v] & 0xFF)) * mVecLimbs)
            }
        }
    }
    pUsed = 0
    for (row in 0..n) {
        for (j in 0..n) {
            for (col in 0..k) {
                Nat.xorTo64(mVecLimbs, P1, p3 + pUsed, accumulator, (((krow + col) << 4) + (S[ncol + j] & 0xFF)) * mVecLimbs)
            }
            pUsed += mVecLimbs
        }
    }
    mVecMultiplyBins(mVecLimbs, n * k, accumulator, PS)
    }

    static public func mayoGenericMCalculateSPS(PS: Array<Int64>, S: Array<Int8>, mVecLimbs: Int64, k: Int64, n: Int64, SPS: Array<Int64>) {
    let kk: Int64 = k * k
    final int accumulatorSize = (mVecLimbs * kk) << 4
    final long[] accumulator = new long[accumulatorSize]
    let kmVecLimbs: Int64 = k * mVecLimbs
    // Accumulation phase
    ion phase        for (int row = 0, nrow = 0, krowmVecLimbs16 = 0; row < k; row++, nrow += n, krowmVecLimbs16 += kmVecLimbs << 4)        {
            for (int j = 0, jkmVecLimbs = 0; j < n; j++, jkmVecLimbs += kmVecLimbs)
            {
                final int sValmVecLimbs = (S[nrow + j] & 0xFF) * mVecLimbs + krowmVecLimbs16; // Unsigned byte value
                for (int col = 0, colmVecLimbs = 0; col < k; col++, colmVecLimbs += mVecLimbs)
                {
                    Nat.xorTo64(mVecLimbs, PS, jkmVecLimbs + colmVecLimbs, accumulator, sValmVecLimbs + (colmVecLimbs << 4));
                }
            }
        }
    // Processing phase
    ing phase        mVecMultiplyBins(mVecLimbs, kk, accumulator, SPS)
    }

    static public func mVecMultiplyBins(mVecLimbs: Int64, len: Int64, bins: Array<Int64>, ps: Array<Int64>) {
    long a, b, t
    let mVecLimbs2: Int64 = mVecLimbs + mVecLimbs,            mVecLimbs3 = mVecLimbs2 + mVecLimbs,            mVecLimbs4 = mVecLimbs3 + mVecLimbs,            mVecLimbs5 = mVecLimbs4 + mVecLimbs,            mVecLimbs6 = mVecLimbs5 + mVecLimbs,            mVecLimbs7 = mVecLimbs6 + mVecLimbs,            mVecLimbs8 = mVecLimbs7 + mVecLimbs,            mVecLimbs9 = mVecLimbs8 + mVecLimbs,            mVecLimbs10 = mVecLimbs9 + mVecLimbs,            mVecLimbs11 = mVecLimbs10 + mVecLimbs,            mVecLimbs12 = mVecLimbs11 + mVecLimbs,            mVecLimbs13 = mVecLimbs12 + mVecLimbs,            mVecLimbs14 = mVecLimbs13 + mVecLimbs,            mVecLimbs15 = mVecLimbs14 + mVecLimbs
    for (i in 0..len) {
        )        {
            for (int j = 0, off = imVecLimbs4; j < mVecLimbs; j++, off++)
            {
                b = bins[off + mVecLimbs5];
                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs10] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                a = bins[off + mVecLimbs11];
                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs12] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs7] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs6] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs14] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs3] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs15] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs8] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs13] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs4] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs9] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                a = bins[off + mVecLimbs2] ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);

                t = b & GF16Utils.MASK_LSB;
                b = bins[off + mVecLimbs] ^ ((b & GF16Utils.NIBBLE_MASK_LSB) >>> 1) ^ ((t << 3) + t);

                t = (a & GF16Utils.MASK_MSB) >>> 3;
                ps[(imVecLimbs4 >> 4) + j] = b ^ ((a & GF16Utils.NIBBLE_MASK_MSB) << 1) ^ ((t << 1) + t);
            }
    }
    }

}