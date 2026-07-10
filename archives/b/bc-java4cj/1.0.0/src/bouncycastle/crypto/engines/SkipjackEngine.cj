// SkipjackEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.SkipjackEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class that {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("invalid parameter passed to SKIPJACK init - " + params.type.getName()) {
    }
    let keyBytes: Array<Int8> = ((KeyParameter)params).getKey()
    this.encrypting = encrypting
    this.key0 = new int[32]
    this.key1 = new int[32]
    this.key2 = new int[32]
    this.key3 = new int[32]
    //
    //
    // expand the key to 128 bytes in 4 parts (saving us a modulo, multiply
    // and an addition).
    //
    multiplydition).      //        for (int i = 0
    i < 32
    i ++)        {
            key0[i] = keyBytes[(i * 4) % 10] & 0xff;
            key1[i] = keyBytes[(i * 4 + 1) % 10] & 0xff;
            key2[i] = keyBytes[(i * 4 + 2) % 10] & 0xff;
            key3[i] = keyBytes[(i * 4 + 3) % 10] & 0xff;
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), 80, params, getPurpose()))
    }

    public func getAlgorithmName(): String {
    return "SKIPJACK"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (key1 == null)        {
            throw new IllegalStateException("SKIPJACK engine not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (encrypting)        {
            encryptBlock(in, inOff, out, outOff) {
    }
    else        {
            decryptBlock(in, inOff, out, outOff);
        }
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func g(k: Int64, w: Int64): Int64 {
    int g1, g2, g3, g4, g5, g6
    g1 = (w >> 8) & 0xff
    g2 = w & 0xff
    g3 = ftable[g2 ^ key0[k]] ^ g1
    g4 = ftable[g3 ^ key1[k]] ^ g2
    g5 = ftable[g4 ^ key2[k]] ^ g3
    g6 = ftable[g5 ^ key3[k]] ^ g4
    return ((g5 << 8) + g6)
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let w1: Int64 = (in[inOff + 0] << 8) + (in[inOff + 1] & 0xff)
    let w2: Int64 = (in[inOff + 2] << 8) + (in[inOff + 3] & 0xff)
    let w3: Int64 = (in[inOff + 4] << 8) + (in[inOff + 5] & 0xff)
    let w4: Int64 = (in[inOff + 6] << 8) + (in[inOff + 7] & 0xff)
    let k: Int64 = 0
    for (t in 0..2) {
        for (i in 0..8) {
            let tmp: Int64 = w4
            w4 = w3
            w3 = w2
            w2 = g(k, w1)
            w1 = w2 ^ tmp ^ (k + 1)
            k++
        }
        for (i in 0..8) {
            let tmp: Int64 = w4
            w4 = w3
            w3 = w1 ^ w2 ^ (k + 1)
            w2 = g(k, w1)
            w1 = tmp
            k++
        }
    }
    out[outOff + 0] = (byte)((w1 >> 8))
    out[outOff + 1] = (byte)(w1)
    out[outOff + 2] = (byte)((w2 >> 8))
    out[outOff + 3] = (byte)(w2)
    out[outOff + 4] = (byte)((w3 >> 8))
    out[outOff + 5] = (byte)(w3)
    out[outOff + 6] = (byte)((w4 >> 8))
    out[outOff + 7] = (byte)(w4)
    return BLOCK_SIZE
    }

    public func h(k: Int64, w: Int64): Int64 {
    int h1, h2, h3, h4, h5, h6
    h1 = w & 0xff
    h2 = (w >> 8) & 0xff
    h3 = ftable[h2 ^ key3[k]] ^ h1
    h4 = ftable[h3 ^ key2[k]] ^ h2
    h5 = ftable[h4 ^ key1[k]] ^ h3
    h6 = ftable[h5 ^ key0[k]] ^ h4
    return ((h6 << 8) + h5)
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let w2: Int64 = (in[inOff + 0] << 8) + (in[inOff + 1] & 0xff)
    let w1: Int64 = (in[inOff + 2] << 8) + (in[inOff + 3] & 0xff)
    let w4: Int64 = (in[inOff + 4] << 8) + (in[inOff + 5] & 0xff)
    let w3: Int64 = (in[inOff + 6] << 8) + (in[inOff + 7] & 0xff)
    let k: Int64 = 31
    for (t in 0..2) {
        for (i in 0..8) {
            let tmp: Int64 = w4
            w4 = w3
            w3 = w2
            w2 = h(k, w1)
            w1 = w2 ^ tmp ^ (k + 1)
            k--
        }
        for (i in 0..8) {
            let tmp: Int64 = w4
            w4 = w3
            w3 = w1 ^ w2 ^ (k + 1)
            w2 = h(k, w1)
            w1 = tmp
            k--
        }
    }
    out[outOff + 0] = (byte)((w2 >> 8))
    out[outOff + 1] = (byte)(w2)
    out[outOff + 2] = (byte)((w1 >> 8))
    out[outOff + 3] = (byte)(w1)
    out[outOff + 4] = (byte)((w4 >> 8))
    out[outOff + 5] = (byte)(w4)
    out[outOff + 6] = (byte)((w3 >> 8))
    out[outOff + 7] = (byte)(w3)
    return BLOCK_SIZE
    }

    public func getPurpose(): CryptoServicePurpose {
    if (key0 == null) {
        return CryptoServicePurpose.ANY
    }
    return (if(encrypting) { CryptoServicePurpose.ENCRYPTION } else { CryptoServicePurpose.DECRYPTION })
    }

}