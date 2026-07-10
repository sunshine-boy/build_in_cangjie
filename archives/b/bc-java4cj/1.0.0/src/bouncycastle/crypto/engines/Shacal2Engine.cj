// Shacal2Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Shacal2Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class Shacal2Engine {

    public func reset() {
    }

    public func getAlgorithmName(): String {
    return "Shacal2"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func init(_forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("only simple KeyParameter expected.") {
    }
    this.forEncryption = _forEncryption
    workingKey = new int[64]
    let key: Array<Int8> = ((KeyParameter)params).getKey()
    setKey(key)
    let keyBits: Int64 = key.size * 8
    (if(CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                    this.getAlgorithmName(), keyBits < 256) { keyBits } else { 256, params, Utils.getPurpose(forEncryption))) })
    }

    public func setKey(kb: Array<Int8>) {
    if (kb.size == 0 || kb.size > 64 || kb.size < 16 || kb.size % 8 != 0)        {
            throw new IllegalArgumentException("Shacal2-key must be 16 - 64 bytes and multiple of 8") {
    }
    bytes2ints(kb, workingKey, 0, 0)
    for (i in 0..64) {
        // Key-Expansion, implicitly Zero-Padding for 16 > i > kb.length/4
        workingKey[i] =                                     ( (workingKey[i-2] >>> 17 | workingKey[i-2] << -17) // corresponds to ROTL n(x) of FIPS PUB 180-2                                        ^ (workingKey[i-2] >>> 19 | workingKey[i-2] << -19)                                        ^ (workingKey[i-2] >>> 10) ) // corresponds to sigma1(x)-Function of FIPS PUB 180-2                                                  + workingKey[i-7]                                                                 + ( (workingKey[i-15] >>> 7 | workingKey[i-15] << -7)                                         ^ (workingKey[i-15] >>> 18 | workingKey[i-15] << -18)                                         ^ (workingKey[i-15] >>> 3) ) // corresponds to sigma0(x)-Function of FIPS PUB 180-2                                            + workingKey[i-16]
    }
    }

    public func encryptBlock(in: Array<Int8>, inOffset: Int64, out: Array<Int8>, outOffset: Int64) {
    let block: Array<Int64> = Array<Int64>(BLOCK_SIZE / 4)
    // corresponds to working variables a,b,c,d,e,f,g,h of FIPS PUB 180-2
    byteBlockToInts(in, block, inOffset, 0)
    for (i in 0..ROUNDS) {
        let tmp: Int64 = (((block[4] >>> 6) | (block[4] << -6))                    ^ ((block[4] >>> 11) | (block[4] << -11))                    ^ ((block[4] >>> 25) | (block[4] << -25)))                    + ((block[4] & block[5]) ^ ((~block[4]) & block[6]))                    + block[7] + K[i] + workingKey[i]
        // corresponds to T1 of FIPS PUB 180-2
        block[7] = block[6]
        block[6] = block[5]
        block[5] = block[4]
        block[4] = block[3] + tmp
        block[3] = block[2]
        block[2] = block[1]
        block[1] = block[0]
        block[0] = tmp                + (((block[0] >>> 2) | (block[0] << -2))                ^ ((block[0] >>> 13) | (block[0] << -13))                ^ ((block[0] >>> 22) | (block[0] << -22)))                + ((block[0] & block[2]) ^ (block[0] & block[3]) ^ (block[2] & block[3]))
        //corresponds to T2 of FIPS PUB 180-2, block[1] and block[2] replaced
    }
    ints2bytes(block, out, outOffset)
    }

    public func decryptBlock(in: Array<Int8>, inOffset: Int64, out: Array<Int8>, outOffset: Int64) {
    let block: Array<Int64> = Array<Int64>(BLOCK_SIZE / 4)
    byteBlockToInts(in, block, inOffset, 0)
    var i = ROUNDS - 1
    while (i >-1) {
        let tmp: Int64 = block[0] - (((block[1] >>> 2) | (block[1] << -2))                ^ ((block[1] >>> 13) | (block[1] << -13))                ^ ((block[1] >>> 22) | (block[1] << -22)))                - ((block[1] & block[2]) ^ (block[1] & block[3]) ^ (block[2] & block[3]))
        // T2
        block[0] = block[1]
        block[1] = block[2]
        block[2] = block[3]
        block[3] = block[4] - tmp
        block[4] = block[5]
        block[5] = block[6]
        block[6] = block[7]
        block[7] = tmp - K[i] - workingKey[i]                - (((block[4] >>> 6) | (block[4] << -6))                ^ ((block[4] >>> 11) | (block[4] << -11))                ^ ((block[4] >>> 25) | (block[4] << -25)))                - ((block[4] & block[5]) ^ ((~block[4]) & block[6]))
        // T1
        i--
    }
    ints2bytes(block, out, outOffset)
    }

    public func processBlock(in: Array<Int8>, inOffset: Int64, out: Array<Int8>, outOffset: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("Shacal2 not initialised") {
    }
    if ((inOffset + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOffset + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (forEncryption)        {
            encryptBlock(in, inOffset, out, outOffset) {
    }
    else        {    
            decryptBlock(in, inOffset, out, outOffset);
        }
    return BLOCK_SIZE
    }

    public func byteBlockToInts(bytes: Array<Int8>, block: Array<Int64>, bytesPos: Int64, blockPos: Int64) {
    for (i in 0..BLOCK_SIZE / 4) {
        block[i] = ((bytes[bytesPos++] & 0xFF) << 24)                | ((bytes[bytesPos++] & 0xFF) << 16)                | ((bytes[bytesPos++] & 0xFF) << 8)                | (bytes[bytesPos++] & 0xFF)
    }
    }

    public func bytes2ints(bytes: Array<Int8>, block: Array<Int64>, bytesPos: Int64, blockPos: Int64) {
    for (i in 0..bytes.size / 4) {
        block[i] = ((bytes[bytesPos++] & 0xFF) << 24)                | ((bytes[bytesPos++] & 0xFF) << 16)                | ((bytes[bytesPos++] & 0xFF) << 8)                | (bytes[bytesPos++] & 0xFF)
    }
    }

    public func ints2bytes(block: Array<Int64>, out: Array<Int8>, pos: Int64) {
    for (i in 0..block.size) {
        out[pos++] = (byte)(block[i] >>> 24)
        out[pos++] = (byte)(block[i] >>> 16)
        out[pos++] = (byte)(block[i] >>> 8)
        out[pos++] = (byte)block[i]
    }
    }

}