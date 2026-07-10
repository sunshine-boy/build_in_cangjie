// AIMerEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.AIMerEngine
// 模块: bouncycastle::pqc::crypto::aimer

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::security

class AIMerEngine {

    public func generate_matrices_L_and_U(matrix_L: Array<Array<Array<Int64>>>, matrix_U: Array<Array<Array<Int64>>>, vector_b: Array<Int64>, iv: Array<Int8>) {
    let buf: Array<Int8> = Array<Int8>(AIM2_NUM_BYTES_FIELD)
    let shake: SHAKEDigest = SHAKEDigest(shakeBitStrength)
    let temp: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    shake.update(iv, 0, AIM2_IV_SIZE)
    for (num in 0..AIM2_NUM_INPUT_SBOX) {
        for (row in 0..AIM2_NUM_BITS_FIELD) {
            shake.doOutput(buf, 0, AIM2_NUM_BYTES_FIELD)
            Pack.littleEndianToLong(buf, 0, temp)
            let wordIndex: Int64 = row >>> 6
            let bitInWord: Int64 = row & 63
            let ormask: Int64 = 1L << bitInWord
            let lmask: Int64 = -1L << bitInWord
            let umask: Int64 = ~lmask
            for (col_word in 0..wordIndex) {
                // L is zero, U is full
                matrix_L[num][row][col_word] = 0
                matrix_U[num][row][col_word] = temp[col_word]
            }
            matrix_L[num][row][wordIndex] = (temp[wordIndex] & lmask) | ormask
            matrix_U[num][row][wordIndex] = (temp[wordIndex] & umask) | ormask
            for (col_word in 0..AIM2_NUM_WORDS_FIELD) {
                // L is full, U is zero
                matrix_L[num][row][col_word] = temp[col_word]
                matrix_U[num][row][col_word] = 0
            }
        }
    }
    // Generate vector_b
    vector_b        shake.doOutput(buf, 0, AIM2_NUM_BYTES_FIELD)
    Pack.littleEndianToLong(buf, 0, vector_b)
    shake.reset()
    }

    public func GF_exp_invmer_e_3(out: Array<Int64>, in: Array<Int64>) {
    let t1: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_6: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_7: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_b: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_d: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    // t1 = in ^ 3
    = in ^ 3        field.GF_sqr_s(table_d, in)
    field.GF_mul_s(t1, table_d, in)
    // table_6 = in ^ 6
    = in ^ 6        field.GF_sqr_s(table_6, t1)
    // table_7 = in ^ 7
    = in ^ 7        field.GF_mul_s(table_7, table_6, in)
    // table_b = in ^ 11
    in ^ 11        field.GF_sqr_s(table_b, table_d)
    field.GF_mul_s(table_b, table_7, table_b)
    // table_d = in ^ 13
    in ^ 13        field.GF_mul_s(table_d, table_b, table_d)
    // t1 = in ^ 0xdd
    in ^ 0xdd        field.GF_sqr_s(t1, table_d)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_mul_s(t1, t1, table_d)
    // t1 = in ^ 0xdd b
    ^ 0xdd b        field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_mul_s(t1, t1, table_b)
    // t1 = in ^ 0xddb b
    ^ 0xddb b        field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_mul_s(t1, t1, table_b)
    // t1 = in ^ 0xddbb 7
    0xddbb 7        field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_mul_s(t1, t1, table_7)
    // t1 = in ^ 0xddbb7 6
    0xddbb7 6        field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_mul_s(t1, t1, table_6)
    // table_7 = in ^ 0xddbb76 e
    xddbb76 e        field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_sqr_s(t1, t1)
    field.GF_mul_s(t1, t1, table_7)
    field.GF_sqr_s(table_7, t1)
    // t1 = in ^ 0xddbb76e ddbb76e
    e ddbb76e        field.GF_sqr_s(t1, table_7)
    for (i in 0..28) {
        field.GF_sqr_s(t1, t1)
    }
    field.GF_mul_s(t1, t1, table_7)
    //block 0: t1 = in ^ 0xddbb76eddbb76e ddbb76e
    //block 1: t1 = in ^ 0xddbb76eddbb76eddbb76e ddbb76e
    //block 2: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76e ddbb76e
    //block 3: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
    //block 4: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
    //block 5: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
    //block 6: t1 = in ^ 0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e ddbb76e
    e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e ddbb76e        for (int block = 0; block < 7; block++)        {
            for (int i = 0; i < 28; i++)
            {
                field.GF_sqr_s(t1, t1);
            }
            field.GF_mul_s(t1, t1, table_7);
        }
    // out = in ^ (0xddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76eddbb76e d)
    dbb76e d)        field.GF_sqr_s(t1, t1);        field.GF_sqr_s(t1, t1);        field.GF_sqr_s(t1, t1);        field.GF_sqr_s(t1, t1);        field.GF_mul_s(out, t1, table_d)
    }

    public func GF_transposed_matmul(c: Array<Int64>, a: Array<Int64>, b: Array<Array<Int64>>) {
    transposed_matmul(c, a, b, false)
    }

    public func transposed_matmul(c: Array<Int64>, a: Array<Int64>, b: Array<Array<Int64>>, add: Bool) {
    match (AIM2_NUM_WORDS_FIELD)        {
        case 2:
            matmul2(c, a, b, add);
            break;
        case 3:
            matmul3(c, a, b, add);
            break;
        default:
            matmul4(c, a, b, add) {
    }
    }

    static public func matmul2(c: Array<Int64>, a: Array<Int64>, b: Array<Array<Int64>>, add: Bool) {
    let t0: Int64 = 0L, t1 = 0L
    let bIndex: Int64 = 0
    for (i in 0..2) {
        let index: Int64 = a[i]
        for (bit in 0..64) {
            let mask: Int64 = -(index & 1L)
            let row: Array<Int64> = b[bIndex++]
            t0 ^= row[0] & mask
            t1 ^= row[1] & mask
            index >>>= 1
        }
    }
    if (add) {
        c[0] ^= t0;
            c[1] ^= t1
    }
    else        {
            c[0] = t0;
            c[1] = t1;
        }
    }

    static public func matmul3(c: Array<Int64>, a: Array<Int64>, b: Array<Array<Int64>>, add: Bool) {
    let t0: Int64 = 0L, t1 = 0L, t2 = 0L
    let bIndex: Int64 = 0
    for (i in 0..3) {
        let index: Int64 = a[i]
        for (bit in 0..64) {
            let mask: Int64 = -(index & 1L)
            let row: Array<Int64> = b[bIndex++]
            t0 ^= row[0] & mask
            t1 ^= row[1] & mask
            t2 ^= row[2] & mask
            index >>>= 1
        }
    }
    if (add) {
        c[0] ^= t0;
            c[1] ^= t1;
            c[2] ^= t2
    }
    else        {
            c[0] = t0;
            c[1] = t1;
            c[2] = t2;
        }
    }

    static public func matmul4(c: Array<Int64>, a: Array<Int64>, b: Array<Array<Int64>>, add: Bool) {
    let t0: Int64 = 0L, t1 = 0L, t2 = 0L, t3 = 0L
    let bIndex: Int64 = 0
    for (i in 0..4) {
        let index: Int64 = a[i]
        for (bit in 0..64) {
            let mask: Int64 = -(index & 1L)
            let row: Array<Int64> = b[bIndex++]
            t0 ^= row[0] & mask
            t1 ^= row[1] & mask
            t2 ^= row[2] & mask
            t3 ^= row[3] & mask
            index >>>= 1
        }
    }
    if (add) {
        c[0] ^= t0;
            c[1] ^= t1;
            c[2] ^= t2;
            c[3] ^= t3
    }
    else        {
            c[0] = t0;
            c[1] = t1;
            c[2] = t2;
            c[3] = t3;
        }
    }

    public func aim2(ct: Array<Int8>, pt: Array<Int8>, iv: Array<Int8>) {
    long[][][] matrix_L = new long[AIM2_NUM_INPUT_SBOX][AIM2_NUM_BITS_FIELD][AIM2_NUM_WORDS_FIELD]
    long[][][] matrix_U = new long[AIM2_NUM_INPUT_SBOX][AIM2_NUM_BITS_FIELD][AIM2_NUM_WORDS_FIELD]
    let vector_b: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    long[][] state = new long[AIM2_NUM_INPUT_SBOX][AIM2_NUM_WORDS_FIELD]
    let pt_GF: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let ct_GF: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    Pack.littleEndianToLong(pt, 0, pt_GF)
    // Generate random matrices L, U and vector b
    vector b        generate_matrices_L_and_U(matrix_L, matrix_U, vector_b, iv)
    // Linear component: constant addition
    addition        for (int i = 0; i < AIM2_NUM_INPUT_SBOX; i++)        {
            Nat.xor64(AIM2_NUM_WORDS_FIELD, pt_GF, aim2_constants[i], state[i]);
        }
    // Non-linear component: inverse Mersenne S-box
    nne S-box        field.GF_exp_invmer_e_1(state[0], state[0])
    field.GF_exp_invmer_e_2(state[1], state[1])
    if (AIM2_NUM_WORDS_FIELD == 4)        {
            GF_exp_invmer_e_3(state[2], state[2]) {
    }
    // Linear component: affine layer
    ine layer        for (int i = 0; i < AIM2_NUM_INPUT_SBOX; i++)        {
            GF_transposed_matmul(state[i], state[i], matrix_U[i]);
            GF_transposed_matmul(state[i], state[i], matrix_L[i]);
        }
    for (i in 0..AIM2_NUM_INPUT_SBOX) {
        Nat.xorTo64(AIM2_NUM_WORDS_FIELD, state[i], state[0])
    }
    Nat.xorTo64(AIM2_NUM_WORDS_FIELD, vector_b, state[0])
    // Non-linear component: Mersenne S-box
    nne S-box        field.GF_exp_mer_e_star(state[0], state[0])
    // Linear component: feed-forward
    -forward        Nat.xor64(AIM2_NUM_WORDS_FIELD, state[0], pt_GF, ct_GF)
    Pack.longToLittleEndian(ct_GF, ct, 0)
    }

    public func expandTrees(nodes: Array<Array<Array<Int8>>>, salt: Array<Int8>, ctx: SHAKEDigest, ctxPre: SHAKEDigest) {
    ctxPre.update(HASH_PREFIX_4)
    ctxPre.update(salt, 0, salt.size)
    for (rep in 0..T) {
        for (index in 0..N) {
            // Clone base context and update with buffer
            ctx.reset(ctxPre)
            ctx.update((byte)rep)
            ctx.update((byte)index)
            ctx.update(nodes[rep][index - 1], 0, seedSize)
            ctx.doOutput(nodes[rep][2 * index - 1], 0, seedSize)
            ctx.doOutput(nodes[rep][2 * index], 0, seedSize)
        }
    }
    }

    public func aim2_sbox_outputs(sboxOutputs: Array<Array<Int64>>, pt: Array<Int64>) {
    // Linear component: constant addition
    addition        for (int i = 0; i < AIM2_NUM_INPUT_SBOX; i++)        {
            Nat.xor64(AIM2_NUM_WORDS_FIELD, pt, aim2_constants[i], sboxOutputs[i]);
        }
    // Non-linear component: inverse Mersenne S-box
    ne S-box        field.GF_exp_invmer_e_1(sboxOutputs[0], sboxOutputs[0])
    field.GF_exp_invmer_e_2(sboxOutputs[1], sboxOutputs[1])
    // For L=3 (aimer256f and aimer256s)
    imer256s)        if (AIM2_NUM_INPUT_SBOX == 3)        {
            GF_exp_invmer_e_3(sboxOutputs[2], sboxOutputs[2]);
        }
    }

    public func GF_transposed_matmul_add(c: Array<Int64>, a: Array<Int64>, b: Array<Array<Int64>>) {
    transposed_matmul(c, a, b, true)
    }

    public func commit_and_expand_tape(tape: Tape, commit: Array<Int8>, ctx: SHAKEDigest, seed: Array<Int8>, rep: Int64, party: Int64) {
    let ctx_precom: SHAKEDigest = SHAKEDigest(ctx)
    ctx_precom.update((byte)rep)
    ctx_precom.update((byte)party)
    ctx_precom.update(seed, 0, seed.size)
    ctx_precom.doOutput(commit, 0, commit.size)
    tape.fromBytes(ctx_precom)
    }

    public func crypto_sign_signature(sig: Array<Int8>, m: Array<Int8>, mlen: Int64, sk: Array<Int8>, params: AIMerParameters, random: SecureRandom): Int64 {
    if (sig == null || m == null || sk == null) {
        return -1
    }
    let sign: AIMerSignature = AIMerSignature(params)
    //////////////////////////////////////////////////////////////////////////
    /////////
    // Phase 1: Committing to the seeds and the execution views of parties. //
    //////////////////////////////////////////////////////////////////////////
    // Nodes for seed trees
    ties. //////////eed trees        byte[][][] nodes = new byte[T][2 * N - 1][seedSize]
    // Commitments for seeds
    or seeds        byte[][][] commits = new byte[T][N][AIMER_COMMIT_SIZE]
    // Multiplication check outputs
    outputs        long[][][][] alpha_v_shares = new long[T][AIM2_NUM_WORDS_FIELD][N][AIM2_NUM_WORDS_FIELD]
    let indicesBytes: Array<Int8> = Array<Int8>(T)
    let indices: Array<Int64> = Array<Int64>(T)
    var pos: Int64
    let ctx: SHAKEDigest = SHAKEDigest(shakeBitStrength)
    // Multiplication check inputs
    ck inputs        MultChk[][] mult_chk = new MultChk[T][N]
    for (rep in 0..T) {
        for (party in 0..N) {
            mult_chk[rep][party] = new MultChk(params)
        }
    }
    // commitments for phase 1
    r phase 1        run_phase_1(sign, commits, nodes, mult_chk, alpha_v_shares, sk, m, mlen, params, random)
    ///////////////////////////////////////////////////////////////////
    /////////
    // Phase 2, 3: Challenging and committing to the simulation of //
    //             the multiplication checking protocol.           //
    ///////////////////////////////////////////////////////////////////
    on of //      //////////        run_phase_2_and_3(sign, alpha_v_shares, mult_chk)
    //////////////////////////////////////////////////////
    /////////
    // Phase 4: Challenging views of the MPC protocols. //
    //////////////////////////////////////////////////////
    cols. //////////        ctx.update(sign.h_2, 0, AIMER_COMMIT_SIZE)
    ctx.doOutput(indicesBytes, 0, T)
    for (rep in 0..T) {
        indices[rep] = (indicesBytes[rep] & 0xFF) & logNMask
    }
    //////////////////////////////////////////////////////
    /////////
    // Phase 5: Opening the views of the MPC protocols. //
    //////////////////////////////////////////////////////
    cols. //////////        Array::copyOf(m,  m.size)
    pos = m.size
    Array::copyOf(sign.salt,  sign.salt.size)
    pos += sign.salt.size
    // Write h_1 and h_2
    1 and h_2        Array::copyOf(sign.h_1,  sign.h_1.size)
    pos += sign.h_1.size
    Array::copyOf(sign.h_2,  sign.h_2.size)
    pos += sign.h_2.size
    for (rep in 0..T) {
        let i_bar: Int64 = indices[rep]
        let proof: Proof = sign.proofs[rep]
        //reveal_all_but(proof.revealPath, nodes[rep], i_bar, params);
        bar, params);            int index = i_bar + N;            for (int depth = 0
        depth < logN
        depth++)            {
                // index ^ 1 is sibling index
                int siblingIndex = (index ^ 1) - 1;
                Array::copyOf(nodes[rep][siblingIndex],  seedSize);
                pos += seedSize;
                index >>= 1;
            }
        Array::copyOf(commits[rep][i_bar],  AIMER_COMMIT_SIZE);            pos += AIMER_COMMIT_SIZE;            Array::copyOf(proof.deltaPtBytes,  proof.deltaPtBytes.size);            pos += proof.deltaPtBytes.size;            for (int i = 0
        i < proof.deltaTsBytes.size
        i++)            {
                Array::copyOf(proof.deltaTsBytes[i],  proof.deltaTsBytes[i].length);
                pos += proof.deltaTsBytes[i].length;
            }
        // Serialize missingAlphaShareBytes
        Array::copyOf(proof.deltaCBytes,  proof.deltaCBytes.size);            pos += proof.deltaCBytes.size;phaShareBytes            Pack.longToLittleEndian(alpha_v_shares[rep][0][i_bar], sig, pos);            pos += AIM2_NUM_BYTES_FIELD
    }
    return 0
    }

    public func reconstructTree(nodes: Array<Array<Int8>>, salt: Array<Int8>, revealPath: Array<Array<Int8>>, repIndex: Int64, coverIndex: Int64) {
    let ctxPre: SHAKEDigest = SHAKEDigest(shakeBitStrength)
    ctxPre.update(HASH_PREFIX_4)
    ctxPre.update(salt, 0, salt.size)
    let ctx: SHAKEDigest = SHAKEDigest(ctxPre)
    var depth: Int64
    while (depth < logN) {
        let path: Int64 = ((coverIndex + N) >> (logN - depth)) ^ 1
        Array::copyOf(revealPath[logN - depth],  seedSize)
        for (index in 0..2 << depth) {
            ctx.reset(ctxPre)
            ctx.update((byte)repIndex)
            ctx.update((byte)index)
            ctx.update(nodes[index - 2], 0, seedSize)
            ctx.doOutput(nodes[2 * index - 2], 0, seedSize)
            ctx.doOutput(nodes[2 * index - 1], 0, seedSize)
        }
        depth++
    }
    let path: Int64 = ((coverIndex + N) >> (logN - depth)) ^ 1
    Array::copyOf(revealPath[logN - depth],  seedSize)
    }

    public func crypto_sign_verify(sig: Array<Int8>, siglen: Int64, m: Array<Int8>, mlen: Int64, pk: Array<Int8>, params: AIMerParameters): Int64 {
    let expectedSigLen: Int64 = params.getSignatureBytes()
    if (siglen != expectedSigLen) {
        return -1
    }
    let temp: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let buf: Array<Int8> = Array<Int8>(AIM2_NUM_BYTES_FIELD)
    long[][] epsilons = new long[L + 1][AIM2_NUM_WORDS_FIELD]
    let ct_GF: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    long[][][] matrix_A = new long[L][AIM2_NUM_BITS_FIELD][AIM2_NUM_WORDS_FIELD]
    let vector_b: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    long[][] pt_shares = new long[N][AIM2_NUM_WORDS_FIELD]
    let alpha: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    // message pre-hashing
    -hashing        byte[] mu = new byte[AIMER_COMMIT_SIZE]
    let indicesBytes: Array<Int8> = Array<Int8>(T)
    let indices: Array<Int64> = Array<Int64>(T)
    let commit: Array<Int8> = Array<Int8>(AIMER_COMMIT_SIZE)
    byte[][] nodes = new byte[2 * N - 2][seedSize]
    // Parse the signature
    ignature        AIMerSignature sign = new AIMerSignature(sig, params)
    let ctx: SHAKEDigest = SHAKEDigest(shakeBitStrength)
    let ctx_h1: SHAKEDigest = SHAKEDigest(shakeBitStrength)
    Pack.littleEndianToLong(pk, AIM2_IV_SIZE, ct_GF)
    // Generate matrix A and vector b from the public key (IV)
    key (IV)        generate_matrix_LU(matrix_A, vector_b, pk)
    ctx.update(sign.h_2, 0, AIMER_COMMIT_SIZE)
    ctx.doOutput(indicesBytes, 0, indicesBytes.size)
    for (rep in 0..T) {
        indices[rep] = (indicesBytes[rep] & 0xFF) & logNMask
    }
    // Compute mu = H(prefix0, pk, m)
    // Prepare epsilon stream from h1
    // Initialise contexts for recomputing h1' and h2'
    // Precomputed context for tape expansion (prefix5 + salt)
    // Process each repetition
    0, pk, m)        ctx.reset();        ctx.update(HASH_PREFIX_0);        ctx.update(pk, 0, AIM2_IV_SIZE + AIM2_NUM_BYTES_FIELD);        ctx.update(m, 0, mlen);        ctx.doOutput(mu, 0, mu.size);m from h1        ctx.reset();        ctx.update(sign.h_1, 0, AIMER_COMMIT_SIZE);' and h2'        ctx_h1.update(HASH_PREFIX_1);        ctx_h1.update(mu, 0, mu.size);        ctx_h1.update(sign.salt, 0, saltSize);        SHAKEDigest ctx_h2 = new SHAKEDigest(shakeBitStrength);        ctx_h2.update(HASH_PREFIX_2);        ctx_h2.update(sign.h_1, 0, AIMER_COMMIT_SIZE);        ctx_h2.update(sign.salt, 0, saltSize);5 + salt)        SHAKEDigest ctx_precom = new SHAKEDigest(shakeBitStrength);        ctx_precom.update(HASH_PREFIX_5);        ctx_precom.update(sign.salt, 0, saltSize);epetition        for (int rep = 0; rep < T; rep++)        {
            long[][][] alpha_v_shares = new long[2][N][AIM2_NUM_WORDS_FIELD];
            int i_bar = indices[rep];
            alpha.fill(0L);
            reconstructTree(nodes, sign.salt, sign.proofs[rep].revealPath, rep, i_bar);

            for (int i = 0; i <= L; i++)
            {
                ctx.doOutput(buf, 0, AIM2_NUM_BYTES_FIELD);
                Pack.littleEndianToLong(buf, 0, epsilons[i]);
            }
            for (int party = 0; party < N; party++)
            {
                if (party == i_bar)
                {
                    ctx_h1.update(sign.proofs[rep].missingCommitment, 0, AIMER_COMMIT_SIZE);
                    Pack.littleEndianToLong(sign.proofs[rep].missingAlphaShareBytes, 0, alpha_v_shares[0][i_bar]);
                    Nat.xorTo64(AIM2_NUM_WORDS_FIELD, alpha_v_shares[0][i_bar], alpha);
                    continue;
                }
                byte[] seed = nodes[N + party - 2];
                Tape tape = new Tape(params);
                commit_and_expand_tape(tape, commit, ctx_precom, seed, rep, party);
                ctx_h1.update(commit, 0, commit.size);

                // Adjust the last share (party == N-1) using delta values from proof
                MultChk mult_chk = new MultChk(params);
                if (party == N - 1)
                {
                    Pack.littleEndianToLong(sign.proofs[rep].deltaPtBytes, 0, temp);
                    Nat.xorTo64(AIM2_NUM_WORDS_FIELD, temp, tape.ptShare);
                    for (int i = 0; i < L; i++)
                    {
                        Pack.littleEndianToLong(sign.proofs[rep].deltaTsBytes[i], 0, temp);
                        Nat.xorTo64(AIM2_NUM_WORDS_FIELD, temp, tape.tShares[i]);
                    }
                    Pack.littleEndianToLong(sign.proofs[rep].deltaCBytes, 0, temp);
                    Nat.xorTo64(AIM2_NUM_WORDS_FIELD, temp, tape.cShare);

                    Array::copyOf(vector_b,  AIM2_NUM_WORDS_FIELD);
                }

                // run the MPC simulation and prepare the mult check inputs
                for (int i = 0; i < L; ++i)
                {
                    Array::copyOf(tape.tShares[i],  mult_chk.xShares[i].length);
                }
                pt_shares[party] = tape.ptShare;
                alpha_v_shares[0][party] = tape.aShare;
                alpha_v_shares[1][party] = tape.cShare;

                aim2_mpc(mult_chk, matrix_A, ct_GF);

                for (int i = 0; i <= L; i++)
                {
                    field.GF_mul_add_s(alpha_v_shares[0][party], mult_chk.xShares[i], epsilons[i]);
                    field.GF_mul_add_s(alpha_v_shares[1][party], mult_chk.zShares[i], epsilons[i]);
                }
                Nat.xorTo64(AIM2_NUM_WORDS_FIELD, alpha_v_shares[0][party], alpha);
            }

            // alpha is opened, so we can finish calculating v_share
            for (int party = 0; party < N; party++)
            {
                if (party == i_bar)
                {
                    continue;
                }
                field.GF_mul_add_s(alpha_v_shares[1][party], pt_shares[party], alpha);
                Nat.xorTo64(AIM2_NUM_WORDS_FIELD, alpha_v_shares[1][party], alpha_v_shares[1][i_bar]);
            }

            // v is opened
            updateH2(N, buf, ctx_h2, alpha_v_shares);

            // NOTE: depend on the order of values in proof_t
            updateH1(ctx_h1, sign.proofs[rep]);
        }
    // Compute h1' and h2'
    // Compare with signature's h1 and h2
    ' and h2'        byte[] h1_prime = new byte[AIMER_COMMIT_SIZE];        ctx_h1.doOutput(h1_prime, 0, h1_prime.size);        byte[] h2_prime = new byte[AIMER_COMMIT_SIZE];        ctx_h2.doOutput(h2_prime, 0, h2_prime.size);h1 and h2        if (!Arrays.constantTimeAreEqual(h1_prime, sign.h_1) || !Arrays.constantTimeAreEqual(h2_prime, sign.h_2))        {
            return -1;
        }
    return 0
    }

    public func updateH1(ctx_h1: SHAKEDigest, proof: Proof) {
    ctx_h1.update(proof.deltaPtBytes, 0, AIM2_NUM_BYTES_FIELD)
    for (i in 0..L) {
        ctx_h1.update(proof.deltaTsBytes[i], 0, AIM2_NUM_BYTES_FIELD)
    }
    ctx_h1.update(proof.deltaCBytes, 0, AIM2_NUM_BYTES_FIELD)
    }

    public func updateH2(N: Int64, buf: Array<Int8>, ctx: SHAKEDigest, alpha_v_shares: Array<Array<Array<Int64>>>) {
    for (party in 0..N) {
        // alpha share
        Pack.longToLittleEndian(alpha_v_shares[0][party], buf, 0)
        ctx.update(buf, 0, AIM2_NUM_BYTES_FIELD)
    }
    for (party in 0..N) {
        // v share
        Pack.longToLittleEndian(alpha_v_shares[1][party], buf, 0)
        ctx.update(buf, 0, AIM2_NUM_BYTES_FIELD)
    }
    }

}