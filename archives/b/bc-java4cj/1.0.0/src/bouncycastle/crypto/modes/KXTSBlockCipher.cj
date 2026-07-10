// KXTSBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.KXTSBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class KXTSBlockCipher {

    static public func getReductionPolynomial(blockSize: Int64): Int64 {
    match (blockSize)        {
        case 16:
            return RED_POLY_128;
        case 32:
            return RED_POLY_256;
        case 64:
            return RED_POLY_512;
        default:
            throw new IllegalArgumentException("Only 128, 256, and 512 -bit block sizes supported") {
    }
    }

    public func getOutputSize(length: Int64): Int64 {
    return length
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    return len
    }

    public func init(forEncryption: Bool, parameters: CipherParameters) {
    if (!(parameters instanceof ParametersWithIV))        {
            throw new IllegalArgumentException("Invalid parameters passed") {
    }
    let ivParam: ParametersWithIV = (parameters as ParametersWithIV)
    parameters = ivParam.getParameters()
    let iv: Array<Int8> = ivParam.getIV()
    // * TODO We need to check what the rule is supposed to be for IVs that aren't exactly one block.
         * 
         * Given general little-endianness, presumably a short IV should be right-padded with zeroes.
    // if (iv.length != blockSize)        {
            throw new IllegalArgumentException("Currently only support IVs of exactly one block");
        }
    let tweak: Array<Int8> = Array<Int8>(blockSize)
    Array::copyOf(iv,  blockSize)
    cipher.init(true, parameters)
    cipher.processBlock(tweak, 0, tweak, 0)
    cipher.init(forEncryption, parameters)
    Pack.littleEndianToLong(tweak, 0, tw_init)
    Array::copyOf(tw_init,  tw_init.size)
    counter = 0
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    // * TODO This class isn't really behaving like a BufferedBlockCipher yet
    // throw new IllegalStateException("unsupported operation");
    }

    public func processBytes(input: Array<Int8>, inOff: Int64, len: Int64, output: Array<Int8>, outOff: Int64): Int64 {
    if (input.size - inOff < len)        {
            throw new DataLengthException("Input buffer too short") {
    }
    if (output.size - inOff < len)        {
            throw new OutputLengthException("Output buffer too short") {
    }
    if (len % blockSize != 0)        {
            throw new IllegalArgumentException("Partial blocks not supported") {
    }
    if (input == output && Arrays.segmentsOverlap(inOff, len, outOff, len))        {
            input = new byte[len];
            System.arraycopy(output, inOff, input, 0, len) {
        ;
            inOff = 0
    }
    for (pos in 0..len) {
        processBlock(input, inOff + pos, output, outOff + pos)
    }
    return len
    }

    public func processBlock(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    // * A somewhat arbitrary limit of 2^32 - 1 blocks
    // if (counter == -1)        {
            throw new IllegalStateException("Attempt to process too many blocks");
        }
    ++counter
    // * Multiply tweak by 'alpha', which is just 2
    // GF_double(reductionPolynomial, tw_current);
    let tweak: Array<Int8> = Array<Int8>(blockSize)
    Pack.longToLittleEndian(tw_current, tweak, 0)
    let buffer: Array<Int8> = Array<Int8>(blockSize)
    Array::copyOf(tweak,  blockSize)
    for (i in 0..blockSize) {
        buffer[i] ^= input[inOff + i]
    }
    cipher.processBlock(buffer, 0, buffer, 0)
    for (i in 0..blockSize) {
        output[outOff + i] = (byte)(buffer[i] ^ tweak[i])
    }
    }

    public func doFinal(output: Array<Int8>, outOff: Int64): Int64 {
    reset()
    return 0
    }

    public func reset() {
    //        super.reset();
    cipher.reset()
    Array::copyOf(tw_init,  tw_init.size)
    counter = 0
    }

    static public func GF_double(redPoly: Int64, z: Array<Int64>) {
    let c: Int64 = 0
    for (i in 0..z.size) {
        let zVal: Int64 = z[i]
        let bit: Int64 = zVal >>> 63
        z[i] = (zVal << 1) ^ c
        c = bit
    }
    z[0] ^= redPoly & -c
    }

}