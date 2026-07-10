// Grain128AEADEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Grain128AEADEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class Grain128AEADEngine {

    public func init(key: Array<Int8>, iv: Array<Int8>) {
    // * Initialize variables.
    // workingIV = new byte[16];
    workingKey = key
    Array::copyOf(iv,  IV_SIZE)
    workingIV[12] = (byte)0xFF
    workingIV[13] = (byte)0xFF
    workingIV[14] = (byte)0xFF
    workingIV[15] = (byte)0x7F
    }

    public func initGrain(auth: Array<Int64>) {
    for (quotient in 0..2) {
        for (remainder in 0..32) {
            auth[quotient] |= getByteKeyStream() << remainder
        }
    }
    }

    public func getOutputNFSR(): Int64 {
    let b0: Int64 = nfsr[0]
    let b3: Int64 = nfsr[0] >>> 3
    let b11: Int64 = nfsr[0] >>> 11
    let b13: Int64 = nfsr[0] >>> 13
    let b17: Int64 = nfsr[0] >>> 17
    let b18: Int64 = nfsr[0] >>> 18
    let b22: Int64 = nfsr[0] >>> 22
    let b24: Int64 = nfsr[0] >>> 24
    let b25: Int64 = nfsr[0] >>> 25
    let b26: Int64 = nfsr[0] >>> 26
    let b27: Int64 = nfsr[0] >>> 27
    let b40: Int64 = nfsr[1] >>> 8
    let b48: Int64 = nfsr[1] >>> 16
    let b56: Int64 = nfsr[1] >>> 24
    let b59: Int64 = nfsr[1] >>> 27
    let b61: Int64 = nfsr[1] >>> 29
    let b65: Int64 = nfsr[2] >>> 1
    let b67: Int64 = nfsr[2] >>> 3
    let b68: Int64 = nfsr[2] >>> 4
    let b70: Int64 = nfsr[2] >>> 6
    let b78: Int64 = nfsr[2] >>> 14
    let b82: Int64 = nfsr[2] >>> 18
    let b84: Int64 = nfsr[2] >>> 20
    let b88: Int64 = nfsr[2] >>> 24
    let b91: Int64 = nfsr[2] >>> 27
    let b92: Int64 = nfsr[2] >>> 28
    let b93: Int64 = nfsr[2] >>> 29
    let b95: Int64 = nfsr[2] >>> 31
    let b96: Int64 = nfsr[3]
    return (b0 ^ b26 ^ b56 ^ b91 ^ b96 ^ b3 & b67 ^ b11 & b13 ^ b17 & b18            ^ b27 & b59 ^ b40 & b48 ^ b61 & b65 ^ b68 & b84 ^ b22 & b24 & b25 ^ b70 & b78 & b82 ^ b88 & b92 & b93 & b95) & 1
    }

    public func getOutputLFSR(): Int64 {
    let s0: Int64 = lfsr[0]
    let s7: Int64 = lfsr[0] >>> 7
    let s38: Int64 = lfsr[1] >>> 6
    let s70: Int64 = lfsr[2] >>> 6
    let s81: Int64 = lfsr[2] >>> 17
    let s96: Int64 = lfsr[3]
    return (s0 ^ s7 ^ s38 ^ s70 ^ s81 ^ s96) & 1
    }

    public func getOutput(): Int64 {
    let b2: Int64 = nfsr[0] >>> 2
    let b12: Int64 = nfsr[0] >>> 12
    let b15: Int64 = nfsr[0] >>> 15
    let b36: Int64 = nfsr[1] >>> 4
    let b45: Int64 = nfsr[1] >>> 13
    let b64: Int64 = nfsr[2]
    let b73: Int64 = nfsr[2] >>> 9
    let b89: Int64 = nfsr[2] >>> 25
    let b95: Int64 = nfsr[2] >>> 31
    let s8: Int64 = lfsr[0] >>> 8
    let s13: Int64 = lfsr[0] >>> 13
    let s20: Int64 = lfsr[0] >>> 20
    let s42: Int64 = lfsr[1] >>> 10
    let s60: Int64 = lfsr[1] >>> 28
    let s79: Int64 = lfsr[2] >>> 15
    let s93: Int64 = lfsr[2] >>> 29
    let s94: Int64 = lfsr[2] >>> 30
    return ((b12 & s8) ^ (s13 & s20) ^ (b95 & s42) ^ (s60 & s79) ^ (b12 & b95 & s94) ^ s93            ^ b2 ^ b15 ^ b36 ^ b45 ^ b64 ^ b73 ^ b89) & 1
    }

    public func shift(array: Array<Int64>, val: Int64) {
    array[0] = (array[0] >>> 1) | (array[1] << 31)
    array[1] = (array[1] >>> 1) | (array[2] << 31)
    array[2] = (array[2] >>> 1) | (array[3] << 31)
    array[3] = (array[3] >>> 1) | (val << 31)
    }

    public func reset(clearMac: Bool) {
    super.reset(clearMac)
    Pack.littleEndianToInt(workingKey, 0, nfsr)
    Pack.littleEndianToInt(workingIV, 0, lfsr)
    Arrays.clear(authAcc)
    Arrays.clear(authSr)
    var output: Int64
    // 320 clocks initialization phase.
    n phase.        for (int i = 0; i < 320; ++i)        {
            output = getOutput();
            shift(nfsr, (getOutputNFSR() ^ lfsr[0] ^ output) & 1);
            shift(lfsr, (getOutputLFSR() ^ output) & 1);
        }
    for (quotient in 0..8) {
        for (remainder in 0..8) {
            output = getOutput()
            shift(nfsr, (getOutputNFSR() ^ lfsr[0] ^ output ^ ((workingKey[quotient]) >> remainder)) & 1)
            shift(lfsr, (getOutputLFSR() ^ output ^ ((workingKey[quotient + 8]) >> remainder)) & 1)
        }
    }
    initGrain(authAcc)
    initGrain(authSr)
    }

    public func updateInternalState(mask: Int64) {
    mask = -mask
    authAcc[0] ^= authSr[0] & mask
    authAcc[1] ^= authSr[1] & mask
    mask = getByteKeyStream()
    authSr[0] = (authSr[0] >>> 1) | (authSr[1] << 31)
    authSr[1] = (authSr[1] >>> 1) | (mask << 31)
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    return getTotalBytesForUpdate(len)
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD1(nextState)
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    authAcc[0] ^= authSr[0]
    authAcc[1] ^= authSr[1]
    Pack.intToLittleEndian(authAcc, mac, 0)
    }

    public func processBufferAAD(input: Array<Int8>, inOff: Int64) {
    }

    public func processFinalAAD() {
    // Encode(ad length) denotes the message length encoded in the DER format.
    format.                int len = aadOperator.getLen()
    let input: Array<Int8> = ((StreamAADOperator)aadOperator).getBytes()
    // Need up to 5 bytes for the DER length as an 'int'
    an 'int'        byte[] ader = new byte[5]
    var pos: Int64
    if (len < 128)        {
            pos = ader.size - 1;
            ader[pos] = (byte) {
        len
    }
    else        {
            pos = ader.size;

            int dl = len;
            do
            {
                ader[--pos] = (byte)dl;
                dl >>>= 8;
            }
            while (dl != 0);

            int count = ader.size - pos;
            ader[--pos] = (byte)(0x80 | count);
        }
    absorbAadData(ader, pos, ader.size - pos)
    absorbAadData(input, 0, len)
    }

    public func absorbAadData(buf: Array<Int8>, off: Int64, len: Int64) {
    for (i in 0..len) {
        let b: Int8 = buf[off + i]
        for (j in 0..8) {
            shift()
            updateInternalState((b >> j) & 1)
        }
    }
    }

    public func getByteKeyStream(): Int64 {
    let rlt: Int64 = getOutput()
    shift()
    return rlt
    }

    public func processBufferEncrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    let len: Int64 = dataOperator.getLen()
    for (i in 0..len) {
        let cc: Int8 = 0, input_i = input[inOff + i]
        for (j in 0..8) {
            let input_i_j: Int64 = (input_i >> j) & 1
            cc |= (input_i_j ^ getByteKeyStream()) << j
            updateInternalState(input_i_j)
        }
        output[outOff + i] = cc
    }
    }

    public func processBufferDecrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    let len: Int64 = dataOperator.getLen()
    for (i in 0..len) {
        let cc: Int8 = 0, input_i = input[inOff + i]
        for (j in 0..8) {
            cc |= (((input_i >> j) & 1) ^ getByteKeyStream()) << j
            updateInternalState((cc >> j) & 1)
        }
        output[outOff + i] = cc
    }
    }

}