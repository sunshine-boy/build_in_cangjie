// ThreefishEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ThreefishEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::TweakableBlockCipherParameters
use bouncycastle::util::Pack

class ThreefishEngine {

    public func init(forEncryption: Bool, params: CipherParameters) {
    final byte[] keyBytes
    final byte[] tweakBytes
    if (params instanceof TweakableBlockCipherParameters)        {
            TweakableBlockCipherParameters tParams = (TweakableBlockCipherParameters)params;
            keyBytes = tParams.getKey().getKey();
            tweakBytes = tParams.getTweak() {
    }
    else if (params instanceof KeyParameter)        {
            keyBytes = ((KeyParameter)params).getKey();
            tweakBytes = null;
        }
    else        {
            throw new IllegalArgumentException("Invalid parameter passed to Threefish init - "
                + params.type.getName());
        }
    var keyWords: Array<Int64>? = null
    var tweakWords: Array<Int64>? = null
    if (keyBytes != null)        {
            if (keyBytes.size != this.blocksizeBytes)
            {
                throw new IllegalArgumentException("Threefish key must be same size as block (" + blocksizeBytes
                    + " bytes)");
            }
            keyWords = new long[blocksizeWords];
            Pack.littleEndianToLong(keyBytes, 0, keyWords) {
    }
    if (tweakBytes != null)        {
            if (tweakBytes.size != TWEAK_SIZE_BYTES)
            {
                throw new IllegalArgumentException("Threefish tweak must be " + TWEAK_SIZE_BYTES + " bytes");
            }
            tweakWords = new long[2];
            Pack.littleEndianToLong(tweakBytes, 0, tweakWords) {
    }
    init(forEncryption, keyWords, tweakWords)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(            this.getAlgorithmName(), 256, params, Utils.getPurpose(forEncryption)))
    }

    public func setKey(key: Array<Int64>) {
    if (key.size != this.blocksizeWords)        {
            throw new IllegalArgumentException("Threefish key must be same size as block (" + blocksizeWords
                + " words)") {
    }
    // * Full subkey schedule is deferred to execution to avoid per cipher overhead (10k for 512,
         * 20k for 1024).
         * 
         * Key and tweak word sequences are repeated, and static MOD17/MOD9/MOD5/MOD3 calculations
         * used, to avoid expensive mod computations during cipher operation.
    // long knw = C_240;
    for (i in 0..blocksizeWords) {
        kw[i] = key[i]
        knw = knw ^ kw[i]
    }
    kw[blocksizeWords] = knw
    Array::copyOf(kw,  blocksizeWords)
    }

    public func setTweak(tweak: Array<Int64>) {
    if (tweak.size != TWEAK_SIZE_WORDS)        {
            throw new IllegalArgumentException("Tweak must be " + TWEAK_SIZE_WORDS + " words.") {
    }
    // * Tweak schedule partially repeated to avoid mod computations during cipher operation
    // t[0] = tweak[0];
    t[1] = tweak[1]
    t[2] = t[0] ^ t[1]
    t[3] = t[0]
    t[4] = t[1]
    }

    public func getAlgorithmName(): String {
    return "Threefish-" + (blocksizeBytes * 8)
    }

    public func getBlockSize(): Int64 {
    return blocksizeBytes
    }

    public func reset() {
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blocksizeBytes) > in.size)        {
            throw new DataLengthException("Input buffer too short") {
    }
    if ((outOff + blocksizeBytes) > out.size)        {
            throw new OutputLengthException("Output buffer too short") {
    }
    Pack.littleEndianToLong(in, inOff, currentBlock)
    processBlock(this.currentBlock, this.currentBlock)
    Pack.longToLittleEndian(currentBlock, out, outOff)
    return blocksizeBytes
    }

    static public func bytesToWord(bytes: Array<final byte>, off: final int): Int64 {
    return Pack.littleEndianToLong(bytes, off)
    }

    static public func wordToBytes(word: final long, bytes: Array<final byte>, off: final int) {
    Pack.longToLittleEndian(word, bytes, off)
    }

    public func encryptBlock(block: Array<Int64>, out: Array<Int64>) {
    final long[] kw = this.kw
    final long[] t = this.t
    final int[] mod9 = MOD9
    final int[] mod3 = MOD3
    // Help the JIT avoid index bounds checks
    unds checks */            if (kw.size != 17)            {
                throw new IllegalArgumentException();
            }
    if (t.size != 5)            {
                throw new IllegalArgumentException() {
    }
    // * Read 8 words of plaintext data, not using arrays for cipher state
    // long b0 = block[0];
    let b1: Int64 = block[1]
    let b2: Int64 = block[2]
    let b3: Int64 = block[3]
    let b4: Int64 = block[4]
    let b5: Int64 = block[5]
    let b6: Int64 = block[6]
    let b7: Int64 = block[7]
    // * First subkey injection.
    // b0 += kw[0];
    b1 += kw[1]
    b2 += kw[2]
    b3 += kw[3]
    b4 += kw[4]
    b5 += kw[5] + t[0]
    b6 += kw[6] + t[1]
    b7 += kw[7]
    // * Rounds loop, unrolled to 8 rounds per iteration.
             * 
             * Unrolling to multiples of 4 avoids the mod 4 check for key injection, and allows
             * inlining of the permutations, which cycle every of 4 rounds (avoiding array
             * index/lookup).
             * 
             * Unrolling to multiples of 8 avoids the mod 8 rotation constant lookup, and allows
             * inlining constant rotation values (avoiding array index/lookup).
    // for (int d = 1; d < (ROUNDS_512 / 4); d += 2)            {
                final int dm9 = mod9[d];
                final int dm3 = mod3[d];

                /*
                 * 4 rounds of mix and permute.
                 * 
                 * Permute schedule has a 4 round cycle, so permutes are inlined in the mix
                 * operations in each 4 round block.
                 */
                b1 = rotlXor(b1, ROTATION_0_0, b0 += b1);
                b3 = rotlXor(b3, ROTATION_0_1, b2 += b3);
                b5 = rotlXor(b5, ROTATION_0_2, b4 += b5);
                b7 = rotlXor(b7, ROTATION_0_3, b6 += b7);

                b1 = rotlXor(b1, ROTATION_1_0, b2 += b1);
                b7 = rotlXor(b7, ROTATION_1_1, b4 += b7);
                b5 = rotlXor(b5, ROTATION_1_2, b6 += b5);
                b3 = rotlXor(b3, ROTATION_1_3, b0 += b3);

                b1 = rotlXor(b1, ROTATION_2_0, b4 += b1);
                b3 = rotlXor(b3, ROTATION_2_1, b6 += b3);
                b5 = rotlXor(b5, ROTATION_2_2, b0 += b5);
                b7 = rotlXor(b7, ROTATION_2_3, b2 += b7);

                b1 = rotlXor(b1, ROTATION_3_0, b6 += b1);
                b7 = rotlXor(b7, ROTATION_3_1, b0 += b7);
                b5 = rotlXor(b5, ROTATION_3_2, b2 += b5);
                b3 = rotlXor(b3, ROTATION_3_3, b4 += b3);

                /*
                 * Subkey injection for first 4 rounds.
                 */
                b0 += kw[dm9];
                b1 += kw[dm9 + 1];
                b2 += kw[dm9 + 2];
                b3 += kw[dm9 + 3];
                b4 += kw[dm9 + 4];
                b5 += kw[dm9 + 5] + t[dm3];
                b6 += kw[dm9 + 6] + t[dm3 + 1];
                b7 += kw[dm9 + 7] + d;

                /*
                 * 4 more rounds of mix/permute
                 */
                b1 = rotlXor(b1, ROTATION_4_0, b0 += b1);
                b3 = rotlXor(b3, ROTATION_4_1, b2 += b3);
                b5 = rotlXor(b5, ROTATION_4_2, b4 += b5);
                b7 = rotlXor(b7, ROTATION_4_3, b6 += b7);

                b1 = rotlXor(b1, ROTATION_5_0, b2 += b1);
                b7 = rotlXor(b7, ROTATION_5_1, b4 += b7);
                b5 = rotlXor(b5, ROTATION_5_2, b6 += b5);
                b3 = rotlXor(b3, ROTATION_5_3, b0 += b3);

                b1 = rotlXor(b1, ROTATION_6_0, b4 += b1);
                b3 = rotlXor(b3, ROTATION_6_1, b6 += b3);
                b5 = rotlXor(b5, ROTATION_6_2, b0 += b5);
                b7 = rotlXor(b7, ROTATION_6_3, b2 += b7);

                b1 = rotlXor(b1, ROTATION_7_0, b6 += b1);
                b7 = rotlXor(b7, ROTATION_7_1, b0 += b7);
                b5 = rotlXor(b5, ROTATION_7_2, b2 += b5);
                b3 = rotlXor(b3, ROTATION_7_3, b4 += b3);

                /*
                 * Subkey injection for next 4 rounds.
                 */
                b0 += kw[dm9 + 1];
                b1 += kw[dm9 + 2];
                b2 += kw[dm9 + 3];
                b3 += kw[dm9 + 4];
                b4 += kw[dm9 + 5];
                b5 += kw[dm9 + 6] + t[dm3 + 1];
                b6 += kw[dm9 + 7] + t[dm3 + 2];
                b7 += kw[dm9 + 8] + d + 1;
            }
    // * Output cipher state.
    // out[0] = b0;
    out[1] = b1
    out[2] = b2
    out[3] = b3
    out[4] = b4
    out[5] = b5
    out[6] = b6
    out[7] = b7
    }

    public func decryptBlock(block: Array<Int64>, state: Array<Int64>) {
    final long[] kw = this.kw
    final long[] t = this.t
    final int[] mod9 = MOD9
    final int[] mod3 = MOD3
    // Help the JIT avoid index bounds checks
    unds checks */            if (kw.size != 17)            {
                throw new IllegalArgumentException();
            }
    if (t.size != 5)            {
                throw new IllegalArgumentException() {
    }
    let b0: Int64 = block[0]
    let b1: Int64 = block[1]
    let b2: Int64 = block[2]
    let b3: Int64 = block[3]
    let b4: Int64 = block[4]
    let b5: Int64 = block[5]
    let b6: Int64 = block[6]
    let b7: Int64 = block[7]
    var d = (ROUNDS_512 / 4) - 1
    while (d >= 1) {
        final int dm9 = mod9[d]
        final int dm3 = mod3[d]
        // Reverse key injection for second 4 rounds
        second 4 rounds */                b0 -= kw[dm9 + 1]
        b1 -= kw[dm9 + 2]
        b2 -= kw[dm9 + 3]
        b3 -= kw[dm9 + 4]
        b4 -= kw[dm9 + 5]
        b5 -= kw[dm9 + 6] + t[dm3 + 1]
        b6 -= kw[dm9 + 7] + t[dm3 + 2]
        b7 -= kw[dm9 + 8] + d + 1
        // Reverse second 4 mix/permute rounds
        /permute rounds */                b1 = xorRotr(b1, ROTATION_7_0, b6)
        b6 -= b1
        b7 = xorRotr(b7, ROTATION_7_1, b0)
        b0 -= b7
        b5 = xorRotr(b5, ROTATION_7_2, b2)
        b2 -= b5
        b3 = xorRotr(b3, ROTATION_7_3, b4)
        b4 -= b3
        b1 = xorRotr(b1, ROTATION_6_0, b4)
        b4 -= b1
        b3 = xorRotr(b3, ROTATION_6_1, b6)
        b6 -= b3
        b5 = xorRotr(b5, ROTATION_6_2, b0)
        b0 -= b5
        b7 = xorRotr(b7, ROTATION_6_3, b2)
        b2 -= b7
        b1 = xorRotr(b1, ROTATION_5_0, b2)
        b2 -= b1
        b7 = xorRotr(b7, ROTATION_5_1, b4)
        b4 -= b7
        b5 = xorRotr(b5, ROTATION_5_2, b6)
        b6 -= b5
        b3 = xorRotr(b3, ROTATION_5_3, b0)
        b0 -= b3
        b1 = xorRotr(b1, ROTATION_4_0, b0)
        b0 -= b1
        b3 = xorRotr(b3, ROTATION_4_1, b2)
        b2 -= b3
        b5 = xorRotr(b5, ROTATION_4_2, b4)
        b4 -= b5
        b7 = xorRotr(b7, ROTATION_4_3, b6)
        b6 -= b7
        // Reverse key injection for first 4 rounds
        first 4 rounds */                b0 -= kw[dm9]
        b1 -= kw[dm9 + 1]
        b2 -= kw[dm9 + 2]
        b3 -= kw[dm9 + 3]
        b4 -= kw[dm9 + 4]
        b5 -= kw[dm9 + 5] + t[dm3]
        b6 -= kw[dm9 + 6] + t[dm3 + 1]
        b7 -= kw[dm9 + 7] + d
        // Reverse first 4 mix/permute rounds
        /permute rounds */                b1 = xorRotr(b1, ROTATION_3_0, b6)
        b6 -= b1
        b7 = xorRotr(b7, ROTATION_3_1, b0)
        b0 -= b7
        b5 = xorRotr(b5, ROTATION_3_2, b2)
        b2 -= b5
        b3 = xorRotr(b3, ROTATION_3_3, b4)
        b4 -= b3
        b1 = xorRotr(b1, ROTATION_2_0, b4)
        b4 -= b1
        b3 = xorRotr(b3, ROTATION_2_1, b6)
        b6 -= b3
        b5 = xorRotr(b5, ROTATION_2_2, b0)
        b0 -= b5
        b7 = xorRotr(b7, ROTATION_2_3, b2)
        b2 -= b7
        b1 = xorRotr(b1, ROTATION_1_0, b2)
        b2 -= b1
        b7 = xorRotr(b7, ROTATION_1_1, b4)
        b4 -= b7
        b5 = xorRotr(b5, ROTATION_1_2, b6)
        b6 -= b5
        b3 = xorRotr(b3, ROTATION_1_3, b0)
        b0 -= b3
        b1 = xorRotr(b1, ROTATION_0_0, b0)
        b0 -= b1
        b3 = xorRotr(b3, ROTATION_0_1, b2)
        b2 -= b3
        b5 = xorRotr(b5, ROTATION_0_2, b4)
        b4 -= b5
        b7 = xorRotr(b7, ROTATION_0_3, b6)
        b6 -= b7
        d -= 2
    }
    // * First subkey uninjection.
    // b0 -= kw[0];
    b1 -= kw[1]
    b2 -= kw[2]
    b3 -= kw[3]
    b4 -= kw[4]
    b5 -= kw[5] + t[0]
    b6 -= kw[6] + t[1]
    b7 -= kw[7]
    // * Output cipher state.
    // state[0] = b0;
    state[1] = b1
    state[2] = b2
    state[3] = b3
    state[4] = b4
    state[5] = b5
    state[6] = b6
    state[7] = b7
    }

}