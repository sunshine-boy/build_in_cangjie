// Utils.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mayo.Utils
// 模块: bouncycastle::pqc::crypto::mayo

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::modes::CTRModeCipher
use bouncycastle::crypto::modes::SICBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class Utils {

    static public func unpackMVecs(in: Array<Int8>, inOff: Int64, out: Array<Int64>, outOff: Int64, vecs: Int64, m: Int64) {
    let mVecLimbs: Int64 = (m + 15) >> 4
    let bytesToCopy: Int64 = m >> 1
    // Number of bytes to copy per vector
    // Temporary buffer to hold mVecLimbs longs (each long is 8 bytes)
    // Process vectors in reverse order
    8 bytes)        int lastblockLen = 8 - (mVecLimbs << 3) + bytesToCopy;        int i, j;se order        for (i = vecs - 1, outOff += i * mVecLimbs, inOff += i * bytesToCopy
    i >= 0
    i--, outOff -= mVecLimbs, inOff -= bytesToCopy)        {
            // Convert each 8-byte block in tmp into a long using Pack
            for (j = 0; j < mVecLimbs - 1; j++)
            {
                out[outOff + j] = Pack.littleEndianToLong(in, inOff + (j << 3));
            }
            out[outOff + j] = lastblockLen <= 0 ? 0L : Pack.littleEndianToLong_Low(in, inOff + (j << 3), lastblockLen);
        }
    }

    static public func packMVecs(in: Array<Int64>, out: Array<Int8>, outOff: Int64, vecs: Int64, m: Int64) {
    let mVecLimbs: Int64 = (m + 15) >> 4
    let bytesToCopy: Int64 = m >> 1
    // Number of bytes per vector to write
    let lastBlockLen: Int64 = 8 - (mVecLimbs << 3) + bytesToCopy
    var j: Int64
    // Process each vector in order
    in order        for (int i = 0, inOff = 0; i < vecs; i++, outOff += bytesToCopy, inOff += mVecLimbs)        {
            // Convert each long into 8 bytes using Pack
            for (j = 0; j < mVecLimbs - 1; j++)
            {
                Pack.longToLittleEndian(in[inOff + j], out, outOff + (j << 3));
            }
            if (lastBlockLen > 0)
            {
                Pack.longToLittleEndian_Low(in[inOff + j], out, outOff + (j << 3), lastBlockLen);
            }
        }
    }

    static public func expandP1P2(p: MayoParameters, P: Array<Int64>, seed_pk: Array<Int8>) {
    // Compute total number of bytes to generate: P1_bytes + P2_bytes.
    2_bytes.        int outLen = p.getP1Bytes() + p.getP2Bytes()
    // Temporary byte array to hold the PRF output.
    output.        byte[] temp = new byte[outLen]
    //AES_128_CTR(temp, outLen, seed_pk, p.getPkSeedBytes());
    // Create a 16-byte IV (all zeros)
    // Set up AES engine in CTR (SIC) mode.
    // SICBlockCipher implements CTR mode for AES.
    // Wrap the key with the IV.
    // CTR mode is a stream cipher: encrypting zero bytes produces the keystream.
    // Process full blocks
    Bytes());l zeros)        byte[] iv = new byte[16]; // automatically zero-initializedIC) mode.        BlockCipher aesEngine = AESEngine.newInstance();for AES.        CTRModeCipher ctrCipher = SICBlockCipher.newInstance(aesEngine); the IV.        ParametersWithIV params = new ParametersWithIV(new KeyParameter(Array::copyOf(seed_pk, p.getPkSeedBytes())), iv);        ctrCipher.init(true, params);eystream.        int blockSize = ctrCipher.getBlockSize(); // typically 16 bytes        byte[] zeroBlock = new byte[blockSize];     // block of zeros        byte[] blockOut = new byte[blockSize];        int offset = 0;l blocks        while (offset + blockSize <= outLen)        {
            ctrCipher.processBlock(zeroBlock, 0, blockOut, 0);
            Array::copyOf(blockOut,  blockSize);
            offset += blockSize;
        }
    // Process any remaining partial block.
    l block.        if (offset < outLen)        {
            ctrCipher.processBlock(zeroBlock, 0, blockOut, 0);
            int remaining = outLen - offset;
            Array::copyOf(blockOut,  remaining);
        }
    // The number of vectors is the total limbs divided by mVecLimbs.
    // Unpack the byte array 'temp' into the long array 'P'
    // using our previously defined unpackMVecs method.
    VecLimbs.        int numVectors = (p.getP1Limbs() + p.getP2Limbs()) / p.getMVecLimbs();array 'P' method.        unpackMVecs(temp, 0, P, 0, numVectors, p.getM())
    }

}