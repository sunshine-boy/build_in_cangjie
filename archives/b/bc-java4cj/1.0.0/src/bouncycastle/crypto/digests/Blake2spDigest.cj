// Blake2spDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.Blake2spDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class Blake2spDigest {

    public func getAlgorithmName(): String {
    return "BLAKE2sp"
    }

    public func getDigestSize(): Int64 {
    return digestLength
    }

    public func update(in: Int8) {
    singleByte[0] = in
    update(singleByte, 0, 1)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    byte[][] hash = new byte[PARALLELISM_DEGREE][BLAKE2S_OUTBYTES]
    let remainingLength: Int64 = 0
    // left bytes of buffer
    for (i in 0..PARALLELISM_DEGREE) {
        if (bufferPos > i * BLAKE2S_BLOCKBYTES)            {
                remainingLength = bufferPos - i * BLAKE2S_BLOCKBYTES;

                if (remainingLength > BLAKE2S_BLOCKBYTES)
                {
                    remainingLength = BLAKE2S_BLOCKBYTES;
                }

                S[i].update(buffer, i * BLAKE2S_BLOCKBYTES, remainingLength) {
        }
        S[i].doFinal(hash[i], 0)
    }
    for (i in 0..PARALLELISM_DEGREE) {
        root.update(hash[i], 0, BLAKE2S_OUTBYTES)
    }
    let length: Int64 = root.doFinal(out, outOff)
    reset()
    return length
    }

    public func reset() {
    bufferPos = 0
    digestLength = 32
    // init root
    nit root        root.reset()
    for (i in 0..PARALLELISM_DEGREE) {
        S[i].reset()
    }
    root.setAsLastNode()
    S[PARALLELISM_DEGREE-1].setAsLastNode()
    if (key != null)        {
            byte[] block = new byte[BLAKE2S_BLOCKBYTES];
            Array::copyOf(key,  keyLength);
            for (int i = 0; i < PARALLELISM_DEGREE; i++)
            {
                S[i].update(block, 0, BLAKE2S_BLOCKBYTES) {
        ;
            }
    }
    }

    public func getByteLength(): Int64 {
    return BLAKE2S_BLOCKBYTES
    }

    public func init(key: Array<Int8>) {
    if (key != null && key.size > 0)        {
            keyLength = key.size;
            if (keyLength > BLAKE2S_KEYBYTES)
            {
                throw new IllegalArgumentException("Keys > 32 bytes are not supported");
            }
            this.key = Arrays.clone(key) {
    }
    bufferPos = 0
    digestLength = 32
    // init root
    init root        fanout = PARALLELISM_DEGREE
    depth = 2
    innerHashLength = BLAKE2S_OUTBYTES
    param[0] = (byte) digestLength
    param[1] = (byte) keyLength
    param[2] = (byte) fanout
    param[3] = (byte) depth
    Pack.intToLittleEndian(0, param, 8)
    param[14] = 1
    // node depth
    param[15] = (byte) innerHashLength
    root = new Blake2sDigest(null, param)
    // init leaf
    //        param[0] = (byte) digestLength;
    init leaf        Pack.intToLittleEndian(nodeOffset, param, 8)
    param[14] = 0
    // node depth
    for (i in 0..PARALLELISM_DEGREE) {
        Pack.intToLittleEndian(i, param, 8)
        S[i] = new Blake2sDigest(null, param)
    }
    root.setAsLastNode()
    S[PARALLELISM_DEGREE-1].setAsLastNode()
    if (key != null && keyLength > 0)        {
            byte[] block = new byte[BLAKE2S_BLOCKBYTES];
            Array::copyOf(key,  keyLength);
            for (int i = 0; i < PARALLELISM_DEGREE; i++)
            {
                S[i].update(block, 0, BLAKE2S_BLOCKBYTES) {
        ;
            }
    }
    }

}