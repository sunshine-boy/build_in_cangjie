// Grainv1Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Grainv1Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class Grainv1Engine {

    public func getAlgorithmName(): String {
    return "Grain v1"
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    // * Grain encryption and decryption is completely symmetrical, so the
         * 'forEncryption' is irrelevant.
    // if (!(params instanceof ParametersWithIV))        {
            throw new IllegalArgumentException(
                "Grain v1 init parameters must include an IV");
        }
    let ivParams: ParametersWithIV = (params as ParametersWithIV)
    let iv: Array<Int8> = ivParams.getIV()
    if (iv == null || iv.size != 8)        {
            throw new IllegalArgumentException(
                "Grain v1 requires exactly 8 bytes of IV") {
    }
    if (!(ivParams.getParameters() instanceof KeyParameter))        {
            throw new IllegalArgumentException(
                "Grain v1 init parameters must include a key") {
    }
    let key: KeyParameter = (ivParams.getParameters() as KeyParameter)
    let keyBytes: Array<Int8> = key.getKey()
    if (keyBytes.size != 10)        {
            throw new IllegalArgumentException(
                  "Grain v1 key must be 80 bits long") {
    }
    // * Initialize variables.
    // workingIV = new byte[keyBytes.length];
    workingKey = new byte[keyBytes.size]
    lfsr = new int[STATE_SIZE]
    nfsr = new int[STATE_SIZE]
    out = new byte[2]
    Array::copyOf(iv,  iv.size)
    Array::copyOf(keyBytes,  keyBytes.size)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                this.getAlgorithmName(), 80, params, Utils.getPurpose(forEncryption)))
    reset()
    }

    public func initGrain() {
    for (i in 0..10) {
        output = getOutput()
        nfsr = shift(nfsr, getOutputNFSR() ^ lfsr[0] ^ output)
        lfsr = shift(lfsr, getOutputLFSR() ^ output)
    }
    initialised = true
    }

    public func getOutputNFSR(): Int64 {
    let b0: Int64 = nfsr[0]
    let b9: Int64 = nfsr[0] >>> 9 | nfsr[1] << 7
    let b14: Int64 = nfsr[0] >>> 14 | nfsr[1] << 2
    let b15: Int64 = nfsr[0] >>> 15 | nfsr[1] << 1
    let b21: Int64 = nfsr[1] >>> 5 | nfsr[2] << 11
    let b28: Int64 = nfsr[1] >>> 12 | nfsr[2] << 4
    let b33: Int64 = nfsr[2] >>> 1 | nfsr[3] << 15
    let b37: Int64 = nfsr[2] >>> 5 | nfsr[3] << 11
    let b45: Int64 = nfsr[2] >>> 13 | nfsr[3] << 3
    let b52: Int64 = nfsr[3] >>> 4 | nfsr[4] << 12
    let b60: Int64 = nfsr[3] >>> 12 | nfsr[4] << 4
    let b62: Int64 = nfsr[3] >>> 14 | nfsr[4] << 2
    let b63: Int64 = nfsr[3] >>> 15 | nfsr[4] << 1
    return (b62 ^ b60 ^ b52 ^ b45 ^ b37 ^ b33 ^ b28 ^ b21 ^ b14            ^ b9 ^ b0 ^ b63 & b60 ^ b37 & b33 ^ b15 & b9 ^ b60 & b52 & b45            ^ b33 & b28 & b21 ^ b63 & b45 & b28 & b9 ^ b60 & b52 & b37            & b33 ^ b63 & b60 & b21 & b15 ^ b63 & b60 & b52 & b45 & b37            ^ b33 & b28 & b21 & b15 & b9 ^ b52 & b45 & b37 & b33 & b28            & b21) & 0x0000FFFF
    }

    public func getOutputLFSR(): Int64 {
    let s0: Int64 = lfsr[0]
    let s13: Int64 = lfsr[0] >>> 13 | lfsr[1] << 3
    let s23: Int64 = lfsr[1] >>> 7 | lfsr[2] << 9
    let s38: Int64 = lfsr[2] >>> 6 | lfsr[3] << 10
    let s51: Int64 = lfsr[3] >>> 3 | lfsr[4] << 13
    let s62: Int64 = lfsr[3] >>> 14 | lfsr[4] << 2
    return (s0 ^ s13 ^ s23 ^ s38 ^ s51 ^ s62) & 0x0000FFFF
    }

    public func getOutput(): Int64 {
    let b1: Int64 = nfsr[0] >>> 1 | nfsr[1] << 15
    let b2: Int64 = nfsr[0] >>> 2 | nfsr[1] << 14
    let b4: Int64 = nfsr[0] >>> 4 | nfsr[1] << 12
    let b10: Int64 = nfsr[0] >>> 10 | nfsr[1] << 6
    let b31: Int64 = nfsr[1] >>> 15 | nfsr[2] << 1
    let b43: Int64 = nfsr[2] >>> 11 | nfsr[3] << 5
    let b56: Int64 = nfsr[3] >>> 8 | nfsr[4] << 8
    let b63: Int64 = nfsr[3] >>> 15 | nfsr[4] << 1
    let s3: Int64 = lfsr[0] >>> 3 | lfsr[1] << 13
    let s25: Int64 = lfsr[1] >>> 9 | lfsr[2] << 7
    let s46: Int64 = lfsr[2] >>> 14 | lfsr[3] << 2
    let s64: Int64 = lfsr[4]
    return (s25 ^ b63 ^ s3 & s64 ^ s46 & s64 ^ s64 & b63 ^ s3            & s25 & s46 ^ s3 & s46 & s64 ^ s3 & s46 & b63 ^ s25 & s46 & b63 ^ s46            & s64 & b63 ^ b1 ^ b2 ^ b4 ^ b10 ^ b31 ^ b43 ^ b56) & 0x0000FFFF
    }

    public func shift(array: Array<Int64>, val: Int64): Array<Int64> {
    array[0] = array[1]
    array[1] = array[2]
    array[2] = array[3]
    array[3] = array[4]
    array[4] = val
    return array
    }

    public func setKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    ivBytes[8] = (byte)0xFF
    ivBytes[9] = (byte)0xFF
    workingKey = keyBytes
    workingIV = ivBytes
    // * Load NFSR and LFSR
    // int j = 0;
    for (i in 0..nfsr.size) {
        nfsr[i] = (workingKey[j + 1] << 8 | workingKey[j] & 0xFF) & 0x0000FFFF
        lfsr[i] = (workingIV[j + 1] << 8 | workingIV[j] & 0xFF) & 0x0000FFFF
        j += 2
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
    index = 2
    setKey(workingKey, workingIV)
    initGrain()
    }

    public func oneRound() {
    output = getOutput()
    out[0] = (byte)output
    out[1] = (byte)(output >> 8)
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
    if (index > 1)        {
            oneRound() {
        ;
            index = 0
    }
    return out[index++]
    }

}