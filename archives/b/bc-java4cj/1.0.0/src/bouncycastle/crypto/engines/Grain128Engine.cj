// Grain128Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Grain128Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class Grain128Engine {

    public func getAlgorithmName(): String {
    return "Grain-128"
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    // * Grain encryption and decryption is completely symmetrical, so the
         * 'forEncryption' is irrelevant.
    // if (!(params instanceof ParametersWithIV))        {
            throw new IllegalArgumentException(
                "Grain-128 Init parameters must include an IV");
        }
    let ivParams: ParametersWithIV = (params as ParametersWithIV)
    let iv: Array<Int8> = ivParams.getIV()
    if (iv == null || iv.size != 12)        {
            throw new IllegalArgumentException(
                "Grain-128 requires exactly 12 bytes of IV") {
    }
    if (!(ivParams.getParameters() instanceof KeyParameter))        {
            throw new IllegalArgumentException(
                "Grain-128 init parameters must include a key") {
    }
    let key: KeyParameter = (ivParams.getParameters() as KeyParameter)
    let keyBytes: Array<Int8> = key.getKey()
    if (keyBytes.size != 16)        {
            throw new IllegalArgumentException(
                  "Grain-128 key must be 128 bits long") {
    }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    // * Initialize variables.
    // workingIV = new byte[keyBytes.length];
    workingKey = new byte[keyBytes.size]
    lfsr = new int[STATE_SIZE]
    nfsr = new int[STATE_SIZE]
    out = new byte[4]
    Array::copyOf(iv,  iv.size)
    Array::copyOf(keyBytes,  keyBytes.size)
    reset()
    }

    public func initGrain() {
    for (i in 0..8) {
        output = getOutput()
        nfsr = shift(nfsr, getOutputNFSR() ^ lfsr[0] ^ output)
        lfsr = shift(lfsr, getOutputLFSR() ^ output)
    }
    initialised = true
    }

    public func getOutputNFSR(): Int64 {
    let b0: Int64 = nfsr[0]
    let b3: Int64 = nfsr[0] >>> 3 | nfsr[1] << 29
    let b11: Int64 = nfsr[0] >>> 11 | nfsr[1] << 21
    let b13: Int64 = nfsr[0] >>> 13 | nfsr[1] << 19
    let b17: Int64 = nfsr[0] >>> 17 | nfsr[1] << 15
    let b18: Int64 = nfsr[0] >>> 18 | nfsr[1] << 14
    let b26: Int64 = nfsr[0] >>> 26 | nfsr[1] << 6
    let b27: Int64 = nfsr[0] >>> 27 | nfsr[1] << 5
    let b40: Int64 = nfsr[1] >>> 8 | nfsr[2] << 24
    let b48: Int64 = nfsr[1] >>> 16 | nfsr[2] << 16
    let b56: Int64 = nfsr[1] >>> 24 | nfsr[2] << 8
    let b59: Int64 = nfsr[1] >>> 27 | nfsr[2] << 5
    let b61: Int64 = nfsr[1] >>> 29 | nfsr[2] << 3
    let b65: Int64 = nfsr[2] >>> 1 | nfsr[3] << 31
    let b67: Int64 = nfsr[2] >>> 3 | nfsr[3] << 29
    let b68: Int64 = nfsr[2] >>> 4 | nfsr[3] << 28
    let b84: Int64 = nfsr[2] >>> 20 | nfsr[3] << 12
    let b91: Int64 = nfsr[2] >>> 27 | nfsr[3] << 5
    let b96: Int64 = nfsr[3]
    return b0 ^ b26 ^ b56 ^ b91 ^ b96 ^ b3 & b67 ^ b11 & b13 ^ b17 & b18            ^ b27 & b59 ^ b40 & b48 ^ b61 & b65 ^ b68 & b84
    }

    public func getOutputLFSR(): Int64 {
    let s0: Int64 = lfsr[0]
    let s7: Int64 = lfsr[0] >>> 7 | lfsr[1] << 25
    let s38: Int64 = lfsr[1] >>> 6 | lfsr[2] << 26
    let s70: Int64 = lfsr[2] >>> 6 | lfsr[3] << 26
    let s81: Int64 = lfsr[2] >>> 17 | lfsr[3] << 15
    let s96: Int64 = lfsr[3]
    return s0 ^ s7 ^ s38 ^ s70 ^ s81 ^ s96
    }

    public func getOutput(): Int64 {
    let b2: Int64 = nfsr[0] >>> 2 | nfsr[1] << 30
    let b12: Int64 = nfsr[0] >>> 12 | nfsr[1] << 20
    let b15: Int64 = nfsr[0] >>> 15 | nfsr[1] << 17
    let b36: Int64 = nfsr[1] >>> 4 | nfsr[2] << 28
    let b45: Int64 = nfsr[1] >>> 13 | nfsr[2] << 19
    let b64: Int64 = nfsr[2]
    let b73: Int64 = nfsr[2] >>> 9 | nfsr[3] << 23
    let b89: Int64 = nfsr[2] >>> 25 | nfsr[3] << 7
    let b95: Int64 = nfsr[2] >>> 31 | nfsr[3] << 1
    let s8: Int64 = lfsr[0] >>> 8 | lfsr[1] << 24
    let s13: Int64 = lfsr[0] >>> 13 | lfsr[1] << 19
    let s20: Int64 = lfsr[0] >>> 20 | lfsr[1] << 12
    let s42: Int64 = lfsr[1] >>> 10 | lfsr[2] << 22
    let s60: Int64 = lfsr[1] >>> 28 | lfsr[2] << 4
    let s79: Int64 = lfsr[2] >>> 15 | lfsr[3] << 17
    let s93: Int64 = lfsr[2] >>> 29 | lfsr[3] << 3
    let s94: Int64 = lfsr[2] >>> 30 | lfsr[3] << 2
    return b12 & s8 ^ s13 & s20 ^ b95 & s42 ^ s60 & s79 ^ b12 & b95 & s94 ^ s93            ^ b2 ^ b15 ^ b36 ^ b45 ^ b64 ^ b73 ^ b89
    }

    public func shift(array: Array<Int64>, val: Int64): Array<Int64> {
    array[0] = array[1]
    array[1] = array[2]
    array[2] = array[3]
    array[3] = val
    return array
    }

    public func setKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    ivBytes[12] = (byte)0xFF
    ivBytes[13] = (byte)0xFF
    ivBytes[14] = (byte)0xFF
    ivBytes[15] = (byte)0xFF
    workingKey = keyBytes
    workingIV = ivBytes
    // * Load NFSR and LFSR
    // int j = 0;
    for (i in 0..nfsr.size) {
        nfsr[i] = ((workingKey[j + 3]) << 24) | ((workingKey[j + 2]) << 16)                & 0x00FF0000 | ((workingKey[j + 1]) << 8) & 0x0000FF00                | ((workingKey[j]) & 0x000000FF)
        lfsr[i] = ((workingIV[j + 3]) << 24) | ((workingIV[j + 2]) << 16)                & 0x00FF0000 | ((workingIV[j + 1]) << 8) & 0x0000FF00                | ((workingIV[j]) & 0x000000FF)
        j += 4
    }
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!initialised)        {
            throw new IllegalStateException(getAlgorithmName()
                + " not initialised") {
    }
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..len) {
        out[outOff + i] = (byte)(in[inOff + i] ^ getKeyStream())
    }
    return len
    }

    public func reset() {
    index = 4
    setKey(workingKey, workingIV)
    initGrain()
    }

    public func oneRound() {
    output = getOutput()
    out[0] = (byte)output
    out[1] = (byte)(output >> 8)
    out[2] = (byte)(output >> 16)
    out[3] = (byte)(output >> 24)
    nfsr = shift(nfsr, getOutputNFSR() ^ lfsr[0])
    lfsr = shift(lfsr, getOutputLFSR())
    }

    public func returnByte(in: Int8): Int8 {
    if (!initialised)        {
            throw new IllegalStateException(getAlgorithmName()
                + " not initialised") {
    }
    return (in ^ getKeyStream()).toInt8()
    }

    public func getKeyStream(): Int8 {
    if (index > 3)        {
            oneRound() {
        ;
            index = 0
    }
    return out[index++]
    }

}