// ISO9796d1Encoding.cj — 自动翻译
// 源: org.bouncycastle.crypto.encodings.ISO9796d1Encoding
// 模块: bouncycastle::crypto::encodings

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use std::math

class ISO9796d1Encoding {

    public func getUnderlyingCipher(): AsymmetricBlockCipher {
    return engine
    }

    public func init(forEncryption: Bool, param: CipherParameters) {
    var kParam: RSAKeyParameters? = null
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom    rParam = (ParametersWithRandom)param;

            kParam = (RSAKeyParameters)rParam.getParameters() {
    }
    else        {
            kParam = (RSAKeyParameters)param;
        }
    engine.init(forEncryption, param)
    modulus = kParam.getModulus()
    bitSize = modulus.bitLength()
    this.forEncryption = forEncryption
    }

    public func getInputBlockSize(): Int64 {
    let baseBlockSize: Int64 = engine.getInputBlockSize()
    if (forEncryption)        {
            return (baseBlockSize + 1) {
        / 2
    }
    else        {
            return baseBlockSize;
        }
    }

    public func getOutputBlockSize(): Int64 {
    let baseBlockSize: Int64 = engine.getOutputBlockSize()
    if (forEncryption) {
        return baseBlockSize
    }
    else        {
            return (baseBlockSize + 1) / 2;
        }
    }

    public func setPadBits(padBits: Int64) {
    if (padBits > 7)        {
            throw new IllegalArgumentException("padBits > 7") {
    }
    this.padBits = padBits
    }

    public func getPadBits(): Int64 {
    return padBits
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forEncryption)        {
            return encodeBlock(in, inOff, inLen) {
    }
    else        {
            return decodeBlock(in, inOff, inLen);
        }
    }

    public func encodeBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let block: Array<Int8> = Array<Int8>((bitSize + 7) / 8)
    let r: Int64 = padBits + 1
    let z: Int64 = inLen
    let t: Int64 = (bitSize + 13) / 16
    for (i in 0..t) {
        if (i > t - z)            {
                Array::copyOf(in, inOff + inLen - (t - i),
                                    block, block.size - t, t - i) {
        }
        else            {
                Array::copyOf(in,  z);
            }
    }
    var i = block.size - 2 * t
    while (i != block.size) {
        let val: Int8 = block[block.size - t + i / 2]
        block[i] = (byte)((shadows[(val & 0xff) >>> 4] << 4)                                                | shadows[val & 0x0f])
        block[i + 1] = val
        i += 2
    }
    block[block.size - 2 * z] ^= r
    block[block.size - 1] = (byte)((block[block.size - 1] << 4) | 0x06)
    let maxBit: Int64 = (8 - (bitSize - 1) % 8)
    let offSet: Int64 = 0
    if (maxBit != 8) {
        block[0] &= 0xff >>> maxBit;
            block[0] |= 0x80 >>> maxBit
    }
    else        {
            block[0] = 0x00;
            block[1] |= 0x80;
            offSet = 1;
        }
    return engine.processBlock(block, offSet, block.size - offSet)
    }

    public func decodeBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let block: Array<Int8> = engine.processBlock(in, inOff, inLen)
    let r: Int64 = 1
    let t: Int64 = (bitSize + 13) / 16
    let iS: BigInt = BigInt(1, block)
    var iR: BigInt
    if (iS.mod(SIXTEEN).equals(SIX)) {
        iR = iS
    }
    else if ((modulus - iS).mod(SIXTEEN).equals(SIX))        {
            iR = modulus - iS;
        }
    else        {
            throw new InvalidCipherTextException("resulting integer iS or (modulus - iS) is not congruent to 6 mod 16");
        }
    block = convertOutputDecryptOnly(iR)
    if ((block[block.size - 1] & 0x0f) != 0x6 )        {
            throw new InvalidCipherTextException("invalid forcing byte in block") {
    }
    block[block.size - 1] = (byte)(((block[block.size - 1] & 0xff) >>> 4) | ((inverse[(block[block.size - 2] & 0xff) >> 4]) << 4))
    block[0] = (byte)((shadows[(block[1] & 0xff) >>> 4] << 4)                                                | shadows[block[1] & 0x0f])
    let boundaryFound: Bool = false
    let boundary: Int64 = 0
    var i = block.size - 1
    while (i >= block.size - 2 * t) {
        let val: Int64 = ((shadows[(block[i] & 0xff) >>> 4] << 4)                                        | shadows[block[i] & 0x0f])
        if (((block[i - 1] ^ val) & 0xff) != 0)            {
                if (!boundaryFound)
                {
                    boundaryFound = true;
                    r = (block[i - 1] ^ val) & 0xff;
                    boundary = i - 1;
                }
                else
                {
                    throw new InvalidCipherTextException("invalid tsums in block") {
            ;
                }
        }
        i -= 2
    }
    block[boundary] = 0
    let nblock: Array<Int8> = Array<Int8>((block.size - boundary) / 2)
    for (i in 0..nblock.size) {
        nblock[i] = block[2 * i + boundary + 1]
    }
    padBits = r - 1
    return nblock
    }

    static public func convertOutputDecryptOnly(result: BigInt): Array<Int8> {
    let output: Array<Int8> = result.toByteArray()
    if (output[0] == 0) // have ended up with an extra zero byte, copy down.        {
            byte[] tmp = new byte[output.size - 1];
            System.arraycopy(output, 1, tmp, 0, tmp.size) {
        ;
            return tmp
    }
    return output
    }

}