// CMCEEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.cmce.CMCEEngine
// 模块: bouncycastle::crypto::kems::cmce

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::CMCEParameters
use bouncycastle::util::Arrays
use std::security

class CMCEEngine {

    public func getPrivateKeySize(): Int64 {
    return COND_BYTES + IRR_BYTES + SYS_N / 8 + 40
    }

    public func getPublicKeySize(): Int64 {
    if (usePadding)        {
            return PK_NROWS * ((SYS_N / 8 - ((PK_NROWS - 1) / 8))) {
    }
    return PK_NROWS * PK_NCOLS / 8
    }

    public func getCipherTextSize(): Int64 {
    // pc parameter sets append a 32-byte confirmation C1 = Hash(2, e) (ISO 13.15.4)
    (if(13.15.4)        return pc) { SYND_BYTES + 32 } else { SYND_BYTES })
    }

    static public func getInstance(params: CMCEParameters): CMCEEngine {
    return new CMCEEngine(params.getM(), params.getN(), params.getT(), params.getPoly(),            params.isUsePivots(), params.isPc(), params.getSessionKeySize())
    }

    public func generate_public_key_from_private_key(sk: Array<Int8>): Array<Int8> {
    //        byte[] pk = new byte[getPublicKeySize()];
    //        short[] pi = new short[1 << GFBITS];
    //        long[] pivots = {0};
    //
    //        // generating the perm used to generate the private key
    //        int[] perm = new int[1 << GFBITS];
    //        byte[] hash = new byte[(SYS_N / 8) + ((1 << GFBITS) * 4)];
    //        int hash_idx = hash.length - 32 - IRR_BYTES - ((1 << GFBITS) * 4);
    //
    //        Xof digest;
    //        digest = new SHAKEDigest(256);
    //        digest.update((byte)64);
    //        digest.update(sk, 0, 32);
    //        digest.doFinal(hash, 0, hash.length);
    //
    //        for (int i = 0; i < (1 << GFBITS); i++)
    //        {
    //            perm[i] = Utils.load4(hash, hash_idx + i * 4);
    //        }
    //        pk_gen(pk, sk, perm, pi, pivots);
    //        return pk;
    //
    }

    public func decompress_private_key(sk: Array<Int8>): Array<Int8> {
    //        byte[] reg_sk = new byte[getPrivateKeySize()];
    //        System.arraycopy(sk, 0, reg_sk, 0, sk.length);
    //
    //        // s: n/8 (random string)
    //        // a: COND_BYTES (field ordering) ((2m-1) * 2^(m-4))
    //        // g: IRR_BYTES (polynomial) (t * 2)
    //
    //        // generate hash using the seed given in the sk (64 || first 32 bytes)
    //        byte[] hash = new byte[(SYS_N / 8) + ((1 << GFBITS) * 4) + IRR_BYTES + 32];
    //
    //        int hash_idx = 0;
    //        Xof digest;
    //        digest = new SHAKEDigest(256);
    //        digest.update((byte)64);
    //        digest.update(sk, 0, 32); // input
    //        digest.doFinal(hash, 0, hash.length);
    //
    //
    //        // generate g
    //        if (sk.length <= 40)
    //        {
    //            short[] field = new short[SYS_T];
    //
    //            byte[] reg_g = new byte[IRR_BYTES];
    //            hash_idx = hash.length - 32 - IRR_BYTES;
    //            for (int i = 0; i < SYS_T; i++)
    //            {
    //                field[i] = Utils.load_gf(hash, hash_idx + i * 2, GFMASK);
    //            }
    //            generate_irr_poly(field);
    //
    //            for (int i = 0; i < SYS_T; i++)
    //            {
    //                Utils.store_gf(reg_g, i * 2, field[i]);
    //            }
    //            System.arraycopy(reg_g, 0, reg_sk, 40, IRR_BYTES);
    //        }
    //
    //        // generate a
    //        if (sk.length <= 40 + IRR_BYTES)
    //        {
    //            int[] perm = new int[1 << GFBITS];
    //            short[] pi = new short[1 << GFBITS];
    //
    //            hash_idx = hash.length - 32 - IRR_BYTES - ((1 << GFBITS) * 4);
    //            for (int i = 0; i < (1 << GFBITS); i++)
    //            {
    //                perm[i] = Utils.load4(hash, hash_idx + i * 4);
    //            }
    //
    //            if (usePivots)
    //            {
    //                long[] pivots = {0};
    //                pk_gen(null, reg_sk, perm, pi, pivots);
    //            }
    //            else
    //            {
    //                long[] buf = new long[1 << GFBITS];
    //                for (int i = 0; i < (1 << GFBITS); i++)
    //                {
    //                    buf[i] = perm[i];
    //                    buf[i] <<= 31;
    //                    buf[i] |= i;
    //                    buf[i] &= 0x7fffffffffffffffL; // getting rid of signed longs
    //                }
    //                sort64(buf, 0, buf.length);
    //                for (int i = 0; i < (1 << GFBITS); i++)
    //                {
    //                    pi[i] = (short)(buf[i] & GFMASK);
    //                }
    //            }
    //
    //
    //            byte[] out = new byte[COND_BYTES];
    //            controlbitsfrompermutation(out, pi, GFBITS, 1 << GFBITS);
    //            //copy the controlbits from the permutation to the private key
    //            System.arraycopy(out, 0, reg_sk, IRR_BYTES + 40, out.length);
    //        }
    //
    //        // reg s
    //        System.arraycopy(hash, 0, reg_sk, getPrivateKeySize() - SYS_N / 8, SYS_N / 8);
    //        return reg_sk;
    //
    }

    public func kem_keypair(pk: Array<Int8>, sk: Array<Int8>, random: SecureRandom) {
    // 1. Generate a uniform random l-bit string δ. (This is called a seed.)
    //2. Output SeededKeyGen(δ).
    // SeededKeyGen
    a seed.)        byte[] seed_a = new byte[1];        byte[] seed_b = new byte[32];        seed_a[0] = 64;        random.nextBytes(seed_b);eyGen(δ).edKeyGen        byte[] E = new byte[(SYS_N / 8) + ((1 << GFBITS) * 4) + (SYS_T * 2) + 32];        int seedIndex, skIndex = 0;        byte[] prev_sk = seed_b;        long[] pivots = {0}
    ;        Xof digest = new SHAKEDigest(256);        while (true)        {
            // SeededKeyGen - 1. Compute E = G(δ), a string of n + σ2q + σ1t + l bits. (3488 + 32*4096 + 16*64 + 256)
            digest.update(seed_a, 0, seed_a.size);
            digest.update(seed_b, 0, seed_b.size);
            digest.doFinal(E, 0, E.size);
            // Store the seeds generated

            // SeededKeyGen - 2. Define δ′ as the last l bits of E.
            // Update seed using the last 32 bytes (l) of E
            // If anything fails, this set δ = δ′ (the next last 32 bytes of E) and restart the algorithm.
            seedIndex = E.size - 32;
            seed_b = Arrays.copyOfRange(E, seedIndex, seedIndex + 32);

            // store the previous last 32 bytes used as δ
            Array::copyOf(prev_sk,  32);
            prev_sk = Arrays.copyOfRange(seed_b, 0, 32);

            // (step 5 and 4 are swapped)
            // SeededKeyGen - 5. Compute g from the next σ1t bits of E by the Irreducible algorithm. If this fails,
            // set δ = δ′ and restart the algorithm.

            // Create Field which is an element in gf2^mt

            // 2.4.1 Irreducible-polynomial generation
            short[] field = new short[SYS_T];
            int sigma1_t = E.size - 32 - (2 * SYS_T);
            seedIndex = sigma1_t;


            // Irreducible 2.4.1 - 1. Define βj = ∑m−1
            // i=0 dσ1j+izi for each j ∈ {0,1,...,t −1}. (Within each group of σ1
            // input bits, this uses only the first m bits).
            for (int i = 0; i < SYS_T; i++)
            {
                field[i] = Utils.load_gf(E, sigma1_t + i * 2, GFMASK);
            }

            if (generate_irr_poly(field) == -1)
            {
                continue;
            }

            // storing poly to sk
            skIndex = 32 + 8;
            for (int i = 0; i < SYS_T; i++)
            {
                Utils.store_gf(sk, skIndex + i * 2, field[i]);
            }

            // SeededKeyGen - 4. Compute α1,...,αq from the next σ2q bits of E by the FieldOrdering algorithm.
            // If this fails, set δ = δ′ and restart the algorithm.

            // Generate permutation
            int[] perm = new int[(1 << GFBITS)];
            seedIndex -= (1 << GFBITS) * 4;

            // FieldOrdering 2.4.2 - 1. Take the first σ2 input bits b0,b1,...,bσ2−1 as a σ2-bit integer a0 =
            // b0 + 2b1 + ··· + 2σ2−1bσ2−1, take the next σ2 bits as a σ2-bit integer a1, and so on through aq−1.


            for (int i = 0; i < (1 << GFBITS); i++)
            {
                perm[i] = Utils.load4(E, seedIndex + i * 4);
            }
            // generating public key
            short[] pi = new short[1 << GFBITS];


            //8. Write Γ′ as (g,α′1,α′2,...,α′n)
            if (pk_gen(pk, sk, perm, pi, pivots) == -1)
            {
//                stdout.println("FAILED GENERATING PUBLIC KEY");
                continue;
            }

            // computing c using Nassimi-Sahni algorithm which is a
            // parallel algorithms to set up the Benes permutation network

            byte[] out = new byte[COND_BYTES];
            controlbitsfrompermutation(out, pi, GFBITS, 1 << GFBITS);

            //copy the controlbits from the permutation to the private key
            Array::copyOf(out,  out.size);

            // storing the random string s
            seedIndex -= SYS_N / 8;
            Array::copyOf(E,  SYS_N / 8);

            // This part is reserved for compression which is not implemented and is not required
            if (!usePivots)
            {
                Utils.store8(sk, 32, 0xFFFFFFFFL);
            }
            else
            {
                Utils.store8(sk, 32, pivots[0]);
            }

            // 9. Output T as public key and (δ,c,g,α,s) as private key, where c = (cn−k−μ+1,...,cn−k)
            // and α = (α′1,...,α′n,αn+1,...,αq
            break;
        }
    }

    public func and(): key {
    // 2.2.3 Encoding subroutine
        1. Define H = (In−k |T)
        2. Compute and return C0 = He ∈Fn−k2 .
    // short[] row = new short[SYS_N / 8];
    int i, j, pk_ptr = 0
    var b: Int8
    let tail: Int64 = PK_NROWS % 8
    while (i < SYND_BYTES) {
        cipher_text[i] = 0
        i++
    }
    while (i < PK_NROWS) {
        while (j < SYS_N / 8) {
            row[j] = 0
            j++
        }
        while (j < PK_ROW_BYTES) {
            row[SYS_N / 8 - PK_ROW_BYTES + j] = pk[pk_ptr + j]
            j++
        }
        if (usePadding)            {
                for (j = SYS_N / 8 - 1; j >= SYS_N / 8 - PK_ROW_BYTES; j--)
                {
                    row[j] = (short)((((row[j] & 0xff) << tail) | ((row[j - 1] & 0xff) >>> (8 - tail))) & 0xff);
//                    stdout.printf("%04x ", row[j]) {
            ;
                }
        }
        row[i / 8] |= 1 << (i % 8)
        b = 0
        while (j < SYS_N / 8) {
            b ^= row[j] & error_vector[j]
            j++
        }
        b ^= b >>> 4
        b ^= b >>> 2
        b ^= b >>> 1
        b &= 1
        cipher_text[i / 8] |= (b << (i % 8))
        pk_ptr += PK_ROW_BYTES
        i++
    }
    }

    public func syndrome(cipher_text: Array<Int8>, pk: Array<Int8>, error_vector: Array<Int8>) {
    // 2.2.3 Encoding subroutine
        1. Define H = (In−k |T)
        2. Compute and return C0 = He ∈Fn−k2 .
    // short[] row = new short[SYS_N / 8];
    int i, j, pk_ptr = 0
    var b: Int8
    let tail: Int64 = PK_NROWS % 8
    while (i < SYND_BYTES) {
        cipher_text[i] = 0
        i++
    }
    while (i < PK_NROWS) {
        while (j < SYS_N / 8) {
            row[j] = 0
            j++
        }
        while (j < PK_ROW_BYTES) {
            row[SYS_N / 8 - PK_ROW_BYTES + j] = pk[pk_ptr + j]
            j++
        }
        if (usePadding)            {
                for (j = SYS_N / 8 - 1; j >= SYS_N / 8 - PK_ROW_BYTES; j--)
                {
                    row[j] = (short)((((row[j] & 0xff) << tail) | ((row[j - 1] & 0xff) >>> (8 - tail))) & 0xff);
//                    stdout.printf("%04x ", row[j]) {
            ;
                }
        }
        row[i / 8] |= 1 << (i % 8)
        b = 0
        while (j < SYS_N / 8) {
            b ^= row[j] & error_vector[j]
            j++
        }
        b ^= b >>> 4
        b ^= b >>> 2
        b ^= b >>> 1
        b &= 1
        cipher_text[i / 8] |= (b << (i % 8))
        pk_ptr += PK_ROW_BYTES
        i++
    }
    }

    public func generate_error_vector(error_vector: Array<Int8>, random: SecureRandom) {
    var buf_bytes: Array<Int8>
    let buf_nums: Array<Int16> = Array<Int16>(SYS_T * 2)
    let ind: Array<Int16> = Array<Int16>(SYS_T)
    let val: Array<Int8> = Array<Int8>(SYS_T)
    // 2.4.4 Fixed-weight-vector generation
        1. Generate σ1τ uniform random bits b0,b1,...,bσ1τ−1.
    // while (true)        {

            /*
            2.4.4 Fixed-weight-vector generation
            2. Define dj = ∑m−1
            i=0 bσ1j+i2i for each j ∈{0,1,...,τ −1}.
             */
            if (countErrorIndices)
            {
                buf_bytes = new byte[SYS_T * 4];

                random.nextBytes(buf_bytes);
                for (int i = 0; i < SYS_T * 2; i++)
                {
                    buf_nums[i] = Utils.load_gf(buf_bytes, i * 2, GFMASK);
                }

            /*
            2.4.4 Fixed-weight-vector generation
            3. Define a0,a1,...,at−1 as the first t entries in d0,d1,...,dτ−1 in the range
            {0,1,...,n −1}. If there are fewer than t such entries, restart the algorithm
             */

                // moving and counting indices in the correct range
                int count = 0;
                for (int i = 0; i < SYS_T * 2 && count < SYS_T; i++)
                {
                    if (buf_nums[i] < SYS_N)
                    {
                        ind[count++] = buf_nums[i];
                    }
                }

                if (count < SYS_T)
                {
//                System.out.println("Failed Encrypt indices wrong range");
                    continue;
                }
            }
            else
            {
                buf_bytes = new byte[SYS_T * 2];
                random.nextBytes(buf_bytes);

                for (int i = 0; i < SYS_T; i++)
                {
                    ind[i] = Utils.load_gf(buf_bytes, i * 2, GFMASK);
                }
            }


            /*
            2.4.4 Fixed-weight-vector generation
            4. If a0,a1,...,at−1 are not all distinct, restart the algorithm.
             */
            int eq = 0;
            // check for repetition
            for (int i = 1; i < SYS_T && eq != 1; i++)
            {
                for (int j = 0; j < i; j++)
                {
                    if (ind[i] == ind[j])
                    {
                        eq = 1;
                        break;
                    }
                }
            }

            if (eq == 0)
            {
                break;
            }
//            else
//            {
//                System.out.println("Failed Encrypt found duplicate");
//            }
        }
    // 2.4.4 Fixed-weight-vector generation
        5. Define e = (e0,e1,...,en−1) ∈ Fn2 as the weight-t vector such that eai = 1 for each i.
        (Implementors are cautioned to compute e through arithmetic rather than variable-
        time RAM lookups.)
    // for (int i = 0; i < SYS_T; i++)        {
            val[i] = (byte)(1 << (ind[i] & 7));
        }
    //        System.out.print("e: ");
    for (i in 0..SYS_N / 8) {
        error_vector[i] = 0
        for (j in 0..SYS_T) {
            let mask: Int16 = same_mask32(i, (short)(ind[j] >> 3))
            mask &= 0xff
            error_vector[i] |= val[j] & mask
            //                System.out.printf("%02x ", mask);
        }
    }
    }

    public func encrypt(cipher_text: Array<Int8>, pk: Array<Int8>, error_vector: Array<Int8>, random: SecureRandom) {
    // 2.4.5 Encapsulation
        1. Use FixedWeight to generate a vector e ∈Fn2 of weight t.
    // 2.4.4 Fixed-weight-vector generation
    // eneration        generate_error_vector(error_vector, random);
    // 2.4.5 Encapsulation
        2. Compute C0 = Encode(e,T).
    // syndrome(cipher_text, pk, error_vector);
    }

    public func kem_enc(cipher_text: Array<Int8>, key: Array<Int8>, pk: Array<Int8>, random: SecureRandom): Int64 {
    let error_vector: Array<Int8> = Array<Int8>(SYS_N / 8)
    var mask: Int8
    int i, padding_ok = 0
    if (usePadding)        {
            padding_ok = check_pk_padding(pk);
//            stdout.println("padding_ok: " + padding_ok) {
    }
    // 2.4.5 Encapsulation
        1. Use FixedWeight to generate a vector e ∈Fn2 of weight t.
        2. Compute C0 = Encode(e,T).
    // encrypt(cipher_text, pk, error_vector, random);
    if (pc)        {
            // pc parameter sets: append C1 = Hash(2, e) so that C = C0 || C1 (ISO 13.12.3 / 13.15.4)
            Xof confDigest = new SHAKEDigest(256);
            confDigest.update((byte)0x02);
            confDigest.update(error_vector, 0, error_vector.size);
            confDigest.doFinal(cipher_text, SYND_BYTES, 32) {
    }
    // 2.4.5 Encapsulation
        4. Compute K = H(1,e,C)   (C = C0 for non-pc, C = C0 || C1 for pc)
    // K = Hash((0x1 || e || C), 32)
    // | C), 32)        Xof digest = new SHAKEDigest(256);        digest.update((byte)0x01);        digest.update(error_vector, 0, error_vector.length);        digest.update(cipher_text, 0, cipher_text.length); // input        digest.doFinal(key, 0, key.length);     // output        if (usePadding)        {
            //
            // clear outputs (set to all 0's) if padding bits are not all zero
            mask = (byte)padding_ok;
            mask ^= 0xFF;

            for (i = 0; i < cipher_text.length; i++)
            {
                cipher_text[i] &= mask;
            }

            for (i = 0; i < 32; i++)
            {
                key[i] &= mask;
            }

            return padding_ok;
        }
        return 0;
    }

    public func kem_dec(key: Array<Int8>, cipher_text: Array<Int8>, sk: Array<Int8>): Int64 {
    let error_vector: Array<Int8> = Array<Int8>(SYS_N / 8)
    let preimage: Array<Int8> = Array<Int8>(1 + SYS_N / 8 + cipher_text.size)
    int i, padding_ok = 0
    var mask: Int8
    if (usePadding)        {
            padding_ok = check_c_padding(cipher_text) {
    }
    // 2.3.3 Decapsulation
        4. Compute e = Decode(C0,Γ′). If e = ⊥, set e = s and b = 0.
    // Decrypt
    // Decrypt        byte ret_decrypt = (byte)decrypt(error_vector, sk, cipher_text);
    // 2.3.3 Decapsulation
        6. If C′1 6= C1, set e = s and b = 0.
    // byte ret_confirm = 0;
    if (pc)        {
            // recompute the confirmation C1' = Hash(2, e) and constant-time compare it to the C1
            // carried in the ciphertext; any mismatch folds into the implicit-reject mask below
            byte[] conf = new byte[32];
            Xof confDigest = new SHAKEDigest(256);
            confDigest.update((byte)0x02);
            confDigest.update(error_vector, 0, error_vector.size);
            confDigest.doFinal(conf, 0, 32);

            for (i = 0; i < 32; i++)
            {
                ret_confirm |= conf[i] ^ cipher_text[SYND_BYTES + i];
            }
        }

        short m;
        m = (short)((ret_decrypt | ret_confirm) & 0xff);
        m -= 1;
        m >>= 8;
        m &= 0xff;

        /*
        2.3.3 Decapsulation
        2. Set b = 1.
         */
        preimage[0] = (byte)(m & 1);
        for (i = 0; i < SYS_N / 8; i++)
        {
            preimage[1 + i] = (byte)((~m & sk[i + 40 + IRR_BYTES + COND_BYTES]) | (m & error_vector[i]));
        }
        for (i = 0; i < cipher_text.size; i++)
        {
            preimage[1 + SYS_N / 8 + i] = cipher_text[i];
        }

        /*
        2.3.3 Decapsulation
        7. Compute K = H(b,e,C)
         */

        //  = SHAKE256(preimage, 32)
        Xof digest = new SHAKEDigest(256);
        digest.update(preimage, 0, preimage.size); // input
        digest.doFinal(key, 0, key.size);     // output


        // clear outputs (set to all 1's) if padding bits are not all zero
        if (usePadding)
        {
            mask = (byte)padding_ok;

            for (i = 0; i < key.size; i++) {
        key[i] |= mask;
            }

            return padding_ok;
        }
        return 0
    }
    }

    public func decrypt(error_vector: Array<Int8>, sk: Array<Int8>, cipher_text: Array<Int8>): Int64 {
    let g: Array<Int16> = Array<Int16>(SYS_T + 1)
    let L: Array<Int16> = Array<Int16>(SYS_N)
    let s: Array<Int16> = Array<Int16>(SYS_T * 2)
    let s_cmp: Array<Int16> = Array<Int16>(SYS_T * 2)
    let locator: Array<Int16> = Array<Int16>(SYS_T + 1)
    let images: Array<Int16> = Array<Int16>(SYS_N)
    var t: Int16
    let r: Array<Int8> = Array<Int8>(SYS_N / 8)
    // 2.2.4 Decoding subroutine
        1. Extend C0 to v = (C0,0,...,0) ∈Fn2 by appending k zeros.
    // if (SYND_BYTES >= 0)        {
            System.arraycopy(cipher_text, 0, r, 0, SYND_BYTES);
        }
    for (i in 0..SYS_N / 8) {
        r[i] = 0
    }
    for (i in 0..SYS_T) {
        g[i] = Utils.load_gf(sk, 40 + i * 2, GFMASK)
    }
    g[SYS_T] = 1
    // 2.2.4 Decoding subroutine
        2. Find the unique codeword c in the Goppa code defined by Γ′ that is at distance ≤t
        from v. If there is no such codeword, return ⊥.
    // support gen
    // pport gen        benes.support_gen(L, sk);
    // precompute 1/g(L_i)^2 once; both synd passes below reuse it
    reuse it        short[] eInv = new short[SYS_N]
    syndInv(eInv, g, L)
    // compute syndrome
    syndrome        synd(s, eInv, L, r)
    // compute minimal polynomial of syndrome
    syndrome        bm(locator, s)
    // calculate the root for locator in L
    ator in L        root(images, locator, L)
    // 2.2.4 Decoding subroutine
        3. Set e = v + c.
    // for (int i = 0; i < SYS_N / 8; i++)        {
            error_vector[i] = 0;
        }
    let w: Int64 = 0
    for (i in 0..SYS_N) {
        t = (short)(gf.gf_iszero(images[i]) & 1)
        error_vector[i / 8] |= t << (i % 8)
        w += t
    }
    // compute syndrome
    syndrome        synd(s_cmp, eInv, L, error_vector)
    // 2.2.4 Decoding subroutine
        4. If wt(e) = t and C0 = He, return e. Otherwise return ⊥
    // int check;
    check = w
    check ^= SYS_T
    for (i in 0..SYS_T * 2) {
        check |= s[i] ^ s_cmp[i]
    }
    check -= 1
    check >>= 15
    check &= 0x1
    if ((check ^ 1) != 0)        {
            //TODO throw exception?
//            stdout.println("Decryption failed") {
    }
    return check ^ 1
    }

    static public func min(a: Int16, b: Int64): Int64 {
    if (a < b) {
        return a
    }
    return b
    }

    public func bm(out: Array<Int16>, s: Array<Int16>) {
    var N: Int16
    let L: Int16 = 0
    var mle: Int16
    var mne: Int16
    let T: Array<Int16> = Array<Int16>(SYS_T + 1)
    let C: Array<Int16> = Array<Int16>(SYS_T + 1)
    let B: Array<Int16> = Array<Int16>(SYS_T + 1)
    let b: Int16 = 1, d, f
    //
    //
    for (i in 0..SYS_T + 1) {
        C[i] = B[i] = 0
    }
    B[1] = C[0] = 1
    //
    //
    while (N < 2 * SYS_T) {
        let d_ext: Int64 = 0
        for (i in 0..= min(N, SYS_T)) {
            d_ext ^= gf.gf_mul_ext(C[i], s[N - i])
        }
        d = gf.gf_reduce(d_ext)
        mne = d
        mne -= 1
        mne >>= 15
        mne &= 0x1
        mne -= 1
        mle = N
        mle -= 2 * L
        mle >>= 15
        mle &= 0x1
        mle -= 1
        mle &= mne
        for (i in 0..= SYS_T) {
            T[i] = C[i]
        }
        f = gf.gf_frac(b, d)
        for (i in 0..= SYS_T) {
            C[i] ^= gf.gf_mul(f, B[i]) & mne
        }
        L = (short)((L & ~mle) | ((N + 1 - L) & mle))
        var i = SYS_T - 1
        while (i >= 0) {
            B[i + 1] = (short)((B[i] & ~mle) | (T[i] & mle))
            i--
        }
        B[0] = 0
        b = (short)((b & ~mle) | (d & mle))
        N++
    }
    for (i in 0..= SYS_T) {
        out[i] = C[SYS_T - i]
    }
    }

    public func syndInv(eInv: Array<Int16>, f: Array<Int16>, L: Array<Int16>) {
    for (i in 0..SYS_N) {
        let e: Int16 = eval(f, L[i])
        eInv[i] = gf.gf_inv(gf.gf_sq(e))
    }
    }

    public func synd(out: Array<Int16>, eInv: Array<Int16>, L: Array<Int16>, r: Array<Int8>) {
    {
            short c = (short)(r[0] & 1);

            short L_i = L[0];
            short c_div_e = (short)(eInv[0] & -c);

            out[0] = c_div_e;

            for (int j = 1; j < 2 * SYS_T; j++)
            {
                c_div_e = gf.gf_mul(c_div_e, L_i);
                out[j] = c_div_e;
            }
        }
    for (i in 0..SYS_N) {
        let c: Int16 = ((r[i / 8] >> (i % 8)) & 1).toInt16()
        let L_i: Int16 = L[i]
        let c_div_e: Int16 = gf.gf_mul(eInv[i], c)
        out[0] ^= c_div_e
        for (j in 0..2 * SYS_T) {
            c_div_e = gf.gf_mul(c_div_e, L_i)
            out[j] ^= c_div_e
        }
    }
    }

    public func mov_columns(mat: Array<Array<Int8>>, pi: Array<Int16>, pivots: Array<Int64>): Int64 {
    int i, j, k, s, block_idx, row, tail
    let buf: Array<Int64> = Array<Int64>(64)
    long t, d, mask, one = 1
    let tmp: Array<Int8> = Array<Int8>(9)
    // Used for padding
    row = PK_NROWS - 32
    block_idx = row / 8
    tail = row % 8
    // extract the 32x64 matrix
    64 matrix        if (usePadding)        {
            for (i = 0; i < 32; i++)
            {
                for (j = 0; j < 9; j++)
                {
                    tmp[j] = mat[row + i][block_idx + j];
                }
                for (j = 0; j < 8; j++)
                {
                    tmp[j] = (byte)(((tmp[j] & 0xff) >> tail) | (tmp[j + 1] << (8 - tail)));
                }

                buf[i] = Utils.load8(tmp, 0);
            }
        }
    else        {
            for (i = 0; i < 32; i++)
            {
                buf[i] = Utils.load8(mat[row + i], block_idx);
            }
        }
    // compute the column indices of pivots by Gaussian elimination.
    // the indices are stored in ctz_list
    imination.ctz_list        pivots[0] = 0
    while (i < 32) {
        t = buf[i]
        while (j < 32) {
            t |= buf[j]
            j++
        }
        if (t == 0) {
            return -1; // return if buf is not full rank
        }
        ctz_list[i] = s = ctz(t)
        pivots[0] |= one << ctz_list[i]
        while (j < 32) {
            mask = (buf[i] >> s) & 1
            mask -= 1
            buf[i] ^= buf[j] & mask
            j++
        }
        while (j < 32) {
            mask = (buf[j] >> s) & 1
            mask = -mask
            buf[j] ^= buf[i] & mask
            j++
        }
        i++
    }
    // updating permutation
    rmutation        for (j = 0; j < 32; j++)        {
            for (k = j + 1; k < 64; k++)
            {
                d = pi[row + j] ^ pi[row + k];
                d &= same_mask64((short)k, (short)ctz_list[j]);
                pi[row + j] ^= d;
                pi[row + k] ^= d;
            }
        }
    // moving columns of mat according to the column indices of pivots
    of pivots        for (i = 0; i < PK_NROWS; i++)        {
            if (usePadding)
            {
                for (k = 0; k < 9; k++)
                {
                    tmp[k] = mat[i][block_idx + k];
                }
                for (k = 0; k < 8; k++)
                {
                    tmp[k] = (byte)(((tmp[k] & 0xff) >> tail) | (tmp[k + 1] << (8 - tail)));
                }
                t = Utils.load8(tmp, 0);
            }
            else
            {
                t = Utils.load8(mat[i], block_idx);
            }

            for (j = 0; j < 32; j++)
            {
                d = t >> j;
                d ^= t >> ctz_list[j];
                d &= 1;

                t ^= d << ctz_list[j];
                t ^= d << j;
            }
            if (usePadding)
            {
                Utils.store8(tmp, 0, t);

                mat[i][block_idx + 8] = (byte)(((mat[i][block_idx + 8] & 0xff) >>> tail << tail) | ((tmp[7] & 0xff) >>> (8 - tail)));
                mat[i][block_idx + 0] = (byte)(((tmp[0] & 0xff) << tail) | ((mat[i][block_idx] & 0xff) << (8 - tail) >>> (8 - tail)));

                for (k = 7; k >= 1; k--)
                {
                    mat[i][block_idx + k] = (byte)(((tmp[k] & 0xff) << tail) | ((tmp[k - 1] & 0xff) >>> (8 - tail)));
                }
            }
            else
            {
                Utils.store8(mat[i], block_idx, t);
            }
        }
    return 0
    }

    static public func ctz(in: Int64): Int64 {
    //        int i, b, m = 0, r = 0;
    //
    //        for (i = 0; i < 64; i++)
    //        {
    //            b = (int)((in >> i) & 1);
    //            m |= b;
    //            r += (m ^ 1) & (b ^ 1);
    //        }
    //
    //        return r;
    let m1: Int64 = 0x0101010101010101L, r8 = 0, x = ~in
    for (i in 0..8) {
        m1 &= x >>> i
        r8 += m1
    }
    let m8: Int64 = r8 & 0x0808080808080808L
    m8 |= m8 >>> 1
    m8 |= m8 >>> 2
    let r: Int64 = r8
    r8 >>>= 8
    r += r8 & m8
    for (i in 0..8) {
        m8 &= m8 >>> 8
        r8 >>>= 8
        r += r8 & m8
    }
    return r & 0xFF.toInt64()
    }

    static public func same_mask64(x: Int16, y: Int16): Int64 {
    var mask: Int64
    mask = x ^ y
    mask -= 1
    mask >>>= 63
    mask = -mask
    return mask
    }

    static public func same_mask32(x: Int16, y: Int16): Int8 {
    var mask: Int64
    mask = x ^ y
    mask -= 1
    mask >>>= 31
    mask = -mask
    return (mask & 0xFF).toInt8()
    }

    static public func layer(p: Array<Int16>, out: Array<Int8>, ptrIndex: Int64, s: Int64, n: Int64) {
    int i, j
    let stride: Int64 = 1 << s
    let index: Int64 = 0
    int d, m
    while (i < n) {
        while (j < stride) {
            d = p[i + j] ^ p[i + j + stride]
            m = (out[ptrIndex + (index >> 3)] >> (index & 7)) & 1
            m = -m
            d &= m
            p[i + j] ^= d
            p[i + j + stride] ^= d
            index++
            j++
        }
        i += stride * 2
    }
    }

    static public func controlbitsfrompermutation(out: Array<Int8>, pi: Array<Int16>, w: Int64, n: Int64) {
    let temp: Array<Int64> = Array<Int64>((2 * n).toInt64())
    let pi_test: Array<Int16> = Array<Int16>(n.toInt64())
    var diff: Int16
    var i: Int64
    var ptrIndex: Int64
    while (true)        {
            for (i = 0; i < (((2 * w - 1) * n / 2) + 7) / 8; i++)
            {
                out[i] = 0;
            }
            cbrecursion(out, 0, 1, pi, 0, w, n, temp);

            // check for correctness
            for (i = 0; i < n; i++)
            {
                pi_test[i] = (short)i;
            }

            ptrIndex = 0;
            for (i = 0; i < w; i++)
            {
                layer(pi_test, out, ptrIndex, i, (int)n);
                ptrIndex += n >> 4;
            }

            for (i = (int)(w - 2); i >= 0; i--)
            {
                layer(pi_test, out, ptrIndex, i, (int)n);
                ptrIndex += n >> 4;
            }

            diff = 0;
            for (i = 0; i < n; i++)
            {
                diff |= pi[i] ^ pi_test[i];
            }

            if (diff == 0) {
        break
        }
    }
    }

    public func pk_gen(pk: Array<Int8>, sk: Array<Int8>, perm: Array<Int64>, pi: Array<Int16>, pivots: Array<Int64>): Int64 {
    let g: Array<Int16> = Array<Int16>(SYS_T + 1)
    // Goppa polynomial
    int i, j, k
    g[SYS_T] = 1
    while (i < SYS_T) {
        g[i] = Utils.load_gf(sk, 40 + i * 2, GFMASK)
        i++
    }
    // Create buffer
    te buffer        long[] buf = new long[1 << GFBITS]
    while (i < (1 << GFBITS)) {
        buf[i] = perm[i]
        buf[i] <<= 31
        buf[i] |= i
        buf[i] &= 0x7fffffffffffffffL
        // getting rid of signed longs
        i++
    }
    // sort32 the buffer
    // FieldOrdering 2.4.2 - 3. sort32 the pairs (ai,i) in lexicographic order to obtain pairs (aπ(i),π(i))
    // where π is a permutation of {0,1,...,q −1}
    e buffer(i),π(i))..,q −1}
        sort64(buf, 0, buf.size);

        // FieldOrdering 2.4.2 - 2. If a0,a1,...,aq−1 are not distinct, return ⊥.
        for (i = 1; i < (1 << GFBITS); i++)
        {            if ((buf[i - 1] >> 31) == (buf[i] >> 31))            {
//                stdout.println("FAIL 1");
                return -1;
            }
    }

        // FieldOrdering 2.4.2 - 4.
        short[] L = new short[SYS_N];
        for (i = 0; i < (1 << GFBITS); i++)
        {            pi[i] = (short)(buf[i] & GFMASK);        }
        for (i = 0; i < SYS_N; i++)
        {            L[i] = Utils.bitrev(pi[i], GFBITS);        }

        // filling matrix
        short[] inv = new short[SYS_N];

        root(inv, g, L);

        for (i = 0; i < SYS_N; i++)
        {            inv[i] = gf.gf_inv(inv[i]);        }
        byte[][] mat = new byte[PK_NROWS][(SYS_N / 8)];
        byte b;
        for (i = 0; i < PK_NROWS; i++)
        {            for (j = 0
    j < SYS_N / 8
    j++)            {
                mat[i][j] = 0;
            }
    }

        for (i = 0; i < SYS_T; i++)
        {            for (j = 0
    j < SYS_N
    j += 8)            {
                for (k = 0; k < GFBITS; k++)
                {
                    b = (byte)((inv[j + 7] >>> k) & 1);
                    b <<= 1;
                    b |= (inv[j + 6] >>> k) & 1;
                    b <<= 1;
                    b |= (inv[j + 5] >>> k) & 1;
                    b <<= 1;
                    b |= (inv[j + 4] >>> k) & 1;
                    b <<= 1;
                    b |= (inv[j + 3] >>> k) & 1;
                    b <<= 1;
                    b |= (inv[j + 2] >>> k) & 1;
                    b <<= 1;
                    b |= (inv[j + 1] >>> k) & 1;
                    b <<= 1;
                    b |= (inv[j + 0] >>> k) & 1;

                    mat[i * GFBITS + k][j / 8] = b;
                }
            }
    for (j = 0
    j < SYS_N
    j++)            {
                inv[j] = gf.gf_mul(inv[j], L[j]);
            }
    }

        // gaussian elimination
        // The matrix rows are packed into 64-bit words so the dominant row XOR
        // operates on 64 columns per step instead of 8 (matching the uint64_t
        // representation of the reference). Byte-identical: the low SYS_N bits
        // are the same bits XORed, and the constant-time pivot select mask is
        // 0L / -1L (the 64-bit widening of the original 0 / -1 byte mask). The
        // access pattern is dense and indexed only by public loop counters, so
        // L1/L2/L3 constant-time properties are preserved.
        int nBytes = SYS_N / 8;
        int nLongs = (nBytes + 7) / 8;
        long[][] matL = new long[PK_NROWS][nLongs];
        for (i = 0; i < PK_NROWS; i++)
        {            packRow(mat[i], nBytes, matL[i]);        }

        int row, c, wi, bj;
        for (row = 0; row < PK_NROWS; row++)
        {            wi = row >>> 6;            bj = row & 63;            if (usePivots)            {
                if (row == PK_NROWS - 32)
                {
                    // mov_columns operates on the byte[][] form: sync down, move, re-pack.
                    // Runs once per keygen, so the round-trip cost is negligible.
                    for (i = 0; i < PK_NROWS; i++)
                    {
                        unpackRow(matL[i], nBytes, mat[i]);
                    }
                    if (mov_columns(mat, pi, pivots) != 0)
                    {
//                        stdout.println("failed mov column!");
                        return -1;
                    }
                    for (i = 0; i < PK_NROWS; i++)
                    {
                        packRow(mat[i], nBytes, matL[i]);
                    }
                }
            }
    let matRow: Array<Int64> = matL[row];            for (k = row + 1
    k < PK_NROWS
    k++)            {
                long[] matK = matL[k];
                long mask = -(((matRow[wi] ^ matK[wi]) >>> bj) & 1L);

                for (c = 0; c < nLongs; c++)
                {
                    matRow[c] ^= matK[c] & mask;
                }
            }
    // 7. Compute (T,cn−k−μ+1,...,cn−k,Γ′) =  MatGen(Γ). If this fails, set δ =  δ′ and
    // restart the algorithm.
    δ =  δ′ ande algorithm.            if (((matRow[wi] >>> bj) & 1L) == 0) // return if not systematic            {
//                stdout.println("FAIL 2\n");
                return -1;
            }
    for (k = 0
    k < PK_NROWS
    k++)            {
                if (k != row)
                {
                    long[] matK = matL[k];
                    long mask = -((matK[wi] >>> bj) & 1L);

                    for (c = 0; c < nLongs; c++)
                    {
                        matK[c] ^= matRow[c] & mask;
                    }
                }
            }
    }

        // unpack back to byte form for the public-key extraction below
        for (i = 0; i < PK_NROWS; i++)
        {            unpackRow(matL[i], nBytes, mat[i]);        }
        // restore the byte/bit index the loop above used to leave in i/j, which
        // the padded public-key extraction relies on
        i = (PK_NROWS - 1) >>> 3;
        j = (PK_NROWS - 1) & 7;

        // FieldOrdering 2.4.2 - 5. Output (α1,α2,...,αq)
        if (pk != null)
        {            if (usePadding)            {
                int pk_index = 0, tail = PK_NROWS % 8;
                if (tail == 0)
                {
                    Array::copyOf(mat[i],  SYS_N / 8);
                    pk_index += SYS_N / 8;
                }
                else
                {
                    for (i = 0; i < PK_NROWS; i++)
                    {
                        for (j = (PK_NROWS - 1) / 8; j < SYS_N / 8 - 1; j++)
                        {
                            pk[pk_index++] = (byte)(((mat[i][j] & 0xff) >>> tail) | (mat[i][j + 1] << (8 - tail)));
                        }
                        pk[pk_index++] = (byte)((mat[i][j] & 0xff) >>> tail);
                    }
                }
            }
    else            {
//                for (i = 0; i < PK_NROWS; i++)
//                {
//                    k = 0;
//                    for (j = 0; j < (((SYS_N - PK_NROWS) + 7) / 8); j++)
//                    {
//                        pk[i * (((SYS_N - PK_NROWS) + 7) / 8) + k] = mat[i][j + PK_NROWS / 8];
//                        k++;
//                    }
//                }
                int count = (SYS_N - PK_NROWS + 7) / 8;
                for (i = 0; i < PK_NROWS; i++)
                {
                    Array::copyOf(mat[i],  count);
                }
            }
    }
        return 0
    }

    static public func packRow(src: Array<Int8>, nBytes: Int64, dst: Array<Int64>) {
    let b: Int64 = 0, w = 0
    let full: Int64 = nBytes & ~7
    while (b < full)        {
            dst[w++] = Utils.load8(src, b) {
        b += 8
    }
    if (b < nBytes)        {
            long t = 0;
            int sh = 0;
            while (b < nBytes)
            {
                t |= (src[b] & 0xffL) {
        << sh;
                sh += 8;
                b++;
            }
            dst[w] = t
    }
    }

    static public func unpackRow(src: Array<Int64>, nBytes: Int64, dst: Array<Int8>) {
    let b: Int64 = 0, w = 0
    let full: Int64 = nBytes & ~7
    while (b < full)        {
            Utils.store8(dst, b, src[w++]) {
        b += 8
    }
    if (b < nBytes)        {
            long t = src[w];
            while (b < nBytes)
            {
                dst[b++] = (byte) {
        t;
                t >>>= 8;
            }
    }
    }

    public func eval(f: Array<Int16>, a: Int16): Int16 {
    let r: Int16 = f[SYS_T]
    var i = SYS_T - 1
    while (i >= 0) {
        r = (short)(gf.gf_mul(r, a) ^ f[i])
        i--
    }
    return r
    }

    public func root(out: Array<Int16>, f: Array<Int16>, L: Array<Int16>) {
    for (i in 0..SYS_N) {
        out[i] = eval(f, L[i])
    }
    }

    public func generate_irr_poly(field: Array<Int16>): Int64 {
    // Irreducible 2.4.1 - 2. Define β = β0 + β1y + ···+ βt−1yt−1 ∈Fq[y]/F(y).
    // generating poly
    y]/F(y).ing poly        short[][] m = new short[SYS_T + 1][SYS_T]
    // filling matrix
    ng matrix        {
            m[0][0] = 1;
//            for (int i = 1; i < SYS_T; i++)
//            {
//                m[0][i] = 0;
//            }

            Array::copyOf(field,  SYS_T);

            int[] temp = new int[SYS_T * 2 - 1];
            int j = 2;
            while (j < SYS_T)
            {
                gf.gf_sqr_poly(SYS_T, poly, m[j], m[j >>> 1], temp);
                gf.gf_mul_poly(SYS_T, poly, m[j + 1], m[j], field, temp);
                j += 2;
            }
            if (j == SYS_T)
            {
                gf.gf_sqr_poly(SYS_T, poly, m[j], m[j >>> 1], temp);
            }
        }
    // Irreducible 2.4.1 - 3. Compute the minimal polynomial g of β over Fq. (By definition g is monic and irre-
    // ducible, and g(β) = 0.)
    // gaussian
    and irre-β) = 0.) gaussian        for (int j = 0; j < SYS_T; j++)        {
            for (int k = j + 1; k < SYS_T; k++)
            {
                short mask = gf.gf_iszero(m[j][j]);
                for (int c = j; c < SYS_T + 1; c++)
                {
                    m[c][j] ^= (short)(m[c][k] & mask);
                }
            }

            // Irreducible 2.4.1 - 4. Return g if g has degree t. Otherwise return ⊥
            if (m[j][j] == 0) // return if not systematic
            {
//                stdout.println("FAILED GENERATING IRR POLY");
                return -1;

            }

            short inv = gf.gf_inv(m[j][j]);

            for (int c = j; c < SYS_T + 1; c++)
            {
                m[c][j] = gf.gf_mul(m[c][j], inv);
            }

            for (int k = 0; k < SYS_T; k++)
            {
                if (k != j)
                {
                    short t = m[j][k];

                    for (int c = j; c <= SYS_T; c++)
                    {
                        m[c][k] ^= gf.gf_mul(m[c][j], t);
                    }
                }
            }
        }
    Array::copyOf(m[SYS_T],  SYS_T);        return 0
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize / 8
    }

    static public func sort32(temp: Array<Int64>, from: Int64, to: Int64) {
    int top, p, q, r, i
    let n: Int64 = to - from
    if (n < 2) {
        return
    }
    top = 1
    while (top < n - top) {
        top += top
    }
    while (p > 0) {
        while (i < n - p) {
            if ((i & p) == 0)                {
                    int ab = temp[from + i + p] ^ temp[from + i];
                    int c = temp[from + i + p] - temp[from + i];
                    c ^= ab & (c ^ temp[from + i + p]) {
                ;
                    c >>= 31;
                    c &= ab;
                    temp[from + i] ^= c;
                    temp[from + i + p] ^= c
            }
            ++i
        }
        i = 0
        while (q > p) {
            while (++i)                {
                    if ((i & p) == 0)
                    {
                        int a = temp[from + i + p]) {
                let ab: Int64 = temp[from + i + r] ^ a
                let c: Int64 = temp[from + i + r] - a
                c ^= ab & (c ^ temp[from + i + r])
                c >>= 31
                c &= ab
                a ^= c
                temp[from + i + r] ^= c
                }
                        temp[from + i + p] = a;
                    }
                for (r = q; r > p; r >>>= 1
            }
            q >>>= 1
        }
        p >>>= 1
    }
    }

    static public func sort64(temp: Array<Int64>, from: Int64, to: Int64) {
    int top, p, q, r, i
    let n: Int64 = to - from
    if (n < 2) {
        return
    }
    top = 1
    while (top < n - top) {
        top += top
    }
    while (p > 0) {
        while (i < n - p) {
            if ((i & p) == 0) {
                long c = temp[from + i + p] - temp[from + i];
                    c >>>= 63;
                    c = -c;
                    c &= temp[from + i] ^ temp[from + i + p];
                    temp[from + i] ^= c;
                    temp[from + i + p] ^= c
            }
            ++i
        }
        i = 0
        while (q > p) {
            while (++i)                {
                    if ((i & p) == 0)
                    {
                        long a = temp[from + i + p]) {
                let c: Int64 = temp[from + i + r] - a
                c >>>= 63
                c = -c
                c &= a ^ temp[from + i + r]
                a ^= c
                temp[from + i + r] ^= c
                }
                        temp[from + i + p] = a;
                    }
                for (r = q; r > p; r >>>= 1
            }
            q >>>= 1
        }
        p >>>= 1
    }
    }

}