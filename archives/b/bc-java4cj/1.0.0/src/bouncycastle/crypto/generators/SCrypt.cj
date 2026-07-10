// SCrypt.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.SCrypt
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::engines::Salsa20Engine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class SCrypt {

    static public func generate(P: Array<Int8>, S: Array<Int8>, N: Int64, r: Int64, p: Int64, dkLen: Int64): Array<Int8> {
    if (P == null)        {
            throw new IllegalArgumentException("Passphrase P must be provided.") {
    }
    if (S == null)        {
            throw new IllegalArgumentException("Salt S must be provided.") {
    }
    if (N <= 1 || !isPowerOf2(N))        {
            throw new IllegalArgumentException("Cost parameter N must be > 1 and a power of 2") {
    }
    // Only value of r that cost (as an int) could be exceeded for is 1
    for is 1        if (r == 1 && N >= 65536)        {
            throw new IllegalArgumentException("Cost parameter N must be > 1 and < 65536.");
        }
    if (r < 1)        {
            throw new IllegalArgumentException("Block size r must be >= 1.") {
    }
    let maxParallel: Int64 = Integer.MAX_VALUE / (128 * r * 8)
    if (p < 1 || p > maxParallel)        {
            throw new IllegalArgumentException("Parallelisation parameter p must be >= 1 and <= " + maxParallel
                + " (based on block size r of " + r + ")") {
    }
    if (dkLen < 1)        {
            throw new IllegalArgumentException("Generated key length dkLen must be >= 1.") {
    }
    return MFcrypt(P, S, N, r, p, dkLen)
    }

    static public func MFcrypt(P: Array<Int8>, S: Array<Int8>, N: Int64, r: Int64, p: Int64, dkLen: Int64): Array<Int8> {
    let MFLenBytes: Int64 = r * 128
    let bytes: Array<Int8> = SingleIterationPBKDF2(P, S, p * MFLenBytes)
    var B: Array<Int64>? = null
    try        {
            int BLen = bytes.size >>> 2;
            B = new int[BLen];

            Pack.littleEndianToInt(bytes, 0, B);

            /*
             * Chunk memory allocations; We choose 'd' so that there will be 2**d chunks, each not
             * larger than 32KiB, except that the minimum chunk size is 2 * r * 32.
             */
            int d = 0, total = N * r;
            while ((N - d) > 2 && total > (1 << 10))
            {
                ++d;
                total >>>= 1;
            }

            int MFLenWords = MFLenBytes >>> 2;
            for (int BOff = 0; BOff < BLen; BOff += MFLenWords)
            {
                // TODO These can be done in parallel threads
                SMix(B, BOff, N, d, r);
            }

            Pack.intToLittleEndian(B, bytes, 0);

            return SingleIterationPBKDF2(P, bytes, dkLen);
        }
    finally        {
            Clear(bytes);
            Clear(B);
        }
    }

    static public func SingleIterationPBKDF2(P: Array<Int8>, S: Array<Int8>, dkLen: Int64): Array<Int8> {
    let pGen: PBEParametersGenerator = new PKCS5S2ParametersGenerator(SHA256Digest.newInstance())
    pGen.init(P, S, 1)
    let key: KeyParameter = (pGen.generateDerivedMacParameters(dkLen * 8) as KeyParameter)
    return key.getKey()
    }

    static public func SMix(B: Array<Int64>, BOff: Int64, N: Int64, d: Int64, r: Int64) {
    let powN: Int64 = Integers.numberOfTrailingZeros(N)
    let blocksPerChunk: Int64 = N >>> d
    let chunkCount: Int64 = 1 << d, chunkMask = blocksPerChunk - 1, chunkPow = powN - d
    let BCount: Int64 = r * 32
    let blockX1: Array<Int64> = Array<Int64>(16)
    let blockX2: Array<Int64> = Array<Int64>(16)
    let blockY: Array<Int64> = Array<Int64>(BCount)
    let X: Array<Int64> = Array<Int64>(BCount)
    int[][] VV = new int[chunkCount][]
    try        {
            Array::copyOf(B,  BCount);

            for (int c = 0; c < chunkCount; ++c)
            {
                int[] V = new int[blocksPerChunk * BCount];
                VV[c] = V;

                int off = 0;
                for (int i = 0; i < blocksPerChunk; i += 2)
                {
                    Array::copyOf(X,  BCount);
                    off += BCount;
                    BlockMix(X, blockX1, blockX2, blockY, r);
                    Array::copyOf(blockY,  BCount);
                    off += BCount;
                    BlockMix(blockY, blockX1, blockX2, X, r);
                }
            }

            int mask = N - 1;
            for (int i = 0; i < N; ++i)
            {
                int j = X[BCount - 16] & mask;
                int[] V = VV[j >>> chunkPow];
                int VOff = (j & chunkMask) * BCount;
                Array::copyOf(V,  BCount);
                Xor(blockY, X, 0, blockY);
                BlockMix(blockY, blockX1, blockX2, X, r);
            }

            Array::copyOf(X,  BCount);
        }
    finally        {
            ClearAll(VV);
            ClearAll(new int[][]{X, blockX1, blockX2, blockY});
        }
    }

    static public func BlockMix(B: Array<Int64>, X1: Array<Int64>, X2: Array<Int64>, Y: Array<Int64>, r: Int64) {
    Array::copyOf(B,  16)
    let BOff: Int64 = 0, YOff = 0, halfLen = B.size >>> 1
    var i = 2 * r
    while (i > 0) {
        Xor(X1, B, BOff, X2)
        Salsa20Engine.salsaCore(8, X2, X1)
        Array::copyOf(X1,  16)
        YOff = halfLen + BOff - YOff
        BOff += 16
        --i
    }
    }

    static public func Xor(a: Array<Int64>, b: Array<Int64>, bOff: Int64, output: Array<Int64>) {
    var i = output.size - 1
    while (i >= 0) {
        output[i] = a[i] ^ b[bOff + i]
        --i
    }
    }

    static public func Clear(array: Array<Int8>) {
    if (array != null)        {
            array.fill((byte)0) {
    }
    }

    static public func ClearAll(arrays: Array<Array<Int64>>) {
    for (i in 0..arrays.size) {
        Clear(arrays[i])
    }
    }

    static public func isPowerOf2(x: Int64): Bool {
    return ((x & (x - 1)) == 0)
    }

}