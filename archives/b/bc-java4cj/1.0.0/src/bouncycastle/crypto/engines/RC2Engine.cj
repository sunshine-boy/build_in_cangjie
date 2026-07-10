// RC2Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RC2Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::*
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::RC2Parameters

class RC2Engine {

    public func generateWorkingKey(key: Array<Int8>, bits: Int64): Array<Int64> {
    var x: Int64
    let xKey: Array<Int64> = Array<Int64>(128)
    var i = 0
    while (i != key.size) {
        xKey[i] = key[i] & 0xff
        i++
    }
    // Phase 1: Expand input key to 128 bytes
    128 bytes        int len = key.size
    if (len < 128)        {
            int     index = 0;

            x = xKey[len - 1];

            do
            {
                x = piTable[(x + xKey[index++]) & 255] & 0xff;
                xKey[len++] = x;
            }
            while (len < 128) {
    }
    // Phase 2 - reduce effective key size to "bits"
    to "bits"        len = (bits + 7) >> 3
    x = piTable[xKey[128 - len] & (255 >> (7 & -bits))] & 0xff
    xKey[128 - len] = x
    var i = 128 - len - 1
    while (i >= 0) {
        x = piTable[x ^ xKey[i + len]] & 0xff
        xKey[i] = x
        i--
    }
    // Phase 3 - copy to newKey in little-endian order
    an order         int[] newKey = new int[64]
    var i = 0
    while (i != newKey.size) {
        newKey[i] = (xKey[2 * i] + (xKey[2 * i + 1] << 8))
        i++
    }
    return newKey
    }

    public func init(encrypting: Bool, params: CipherParameters) {
    this.encrypting = encrypting
    var key: Array<Int8>
    if (params instanceof RC2Parameters)        {
            RC2Parameters   param = (RC2Parameters)params;

            workingKey = generateWorkingKey(param.getKey(),
                                            param.getEffectiveKeyBits());
            key = param.getKey() {
    }
    else if (params instanceof KeyParameter)        {
            key = ((KeyParameter)params).getKey();

            workingKey = generateWorkingKey(key, key.size * 8);
        }
    else        {
            throw new IllegalArgumentException("invalid parameter passed to RC2 init - " + params.type.getName());
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), key.size * 8, params, Utils.getPurpose(encrypting)))
    }

    public func reset() {
    }

    public func getAlgorithmName(): String {
    return "RC2"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("RC2 engine not initialised") {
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

    public func rotateWordLeft(x: Int64, y: Int64): Int64 {
    x &= 0xffff
    return (x << y) | (x >> (16 - y))
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    int x76, x54, x32, x10
    x76 = ((in[inOff + 7] & 0xff) << 8) + (in[inOff + 6] & 0xff)
    x54 = ((in[inOff + 5] & 0xff) << 8) + (in[inOff + 4] & 0xff)
    x32 = ((in[inOff + 3] & 0xff) << 8) + (in[inOff + 2] & 0xff)
    x10 = ((in[inOff + 1] & 0xff) << 8) + (in[inOff + 0] & 0xff)
    for (i in 0..= 16) {
        x10 = rotateWordLeft(x10 + (x32 & ~x76) + (x54 & x76) + workingKey[i  ], 1)
        x32 = rotateWordLeft(x32 + (x54 & ~x10) + (x76 & x10) + workingKey[i+1], 2)
        x54 = rotateWordLeft(x54 + (x76 & ~x32) + (x10 & x32) + workingKey[i+2], 3)
        x76 = rotateWordLeft(x76 + (x10 & ~x54) + (x32 & x54) + workingKey[i+3], 5)
    }
    x10 += workingKey[x76 & 63]
    x32 += workingKey[x10 & 63]
    x54 += workingKey[x32 & 63]
    x76 += workingKey[x54 & 63]
    for (i in 0..= 40) {
        x10 = rotateWordLeft(x10 + (x32 & ~x76) + (x54 & x76) + workingKey[i  ], 1)
        x32 = rotateWordLeft(x32 + (x54 & ~x10) + (x76 & x10) + workingKey[i+1], 2)
        x54 = rotateWordLeft(x54 + (x76 & ~x32) + (x10 & x32) + workingKey[i+2], 3)
        x76 = rotateWordLeft(x76 + (x10 & ~x54) + (x32 & x54) + workingKey[i+3], 5)
    }
    x10 += workingKey[x76 & 63]
    x32 += workingKey[x10 & 63]
    x54 += workingKey[x32 & 63]
    x76 += workingKey[x54 & 63]
    for (i in 0..64) {
        x10 = rotateWordLeft(x10 + (x32 & ~x76) + (x54 & x76) + workingKey[i  ], 1)
        x32 = rotateWordLeft(x32 + (x54 & ~x10) + (x76 & x10) + workingKey[i+1], 2)
        x54 = rotateWordLeft(x54 + (x76 & ~x32) + (x10 & x32) + workingKey[i+2], 3)
        x76 = rotateWordLeft(x76 + (x10 & ~x54) + (x32 & x54) + workingKey[i+3], 5)
    }
    out[outOff + 0] = (byte)x10
    out[outOff + 1] = (byte)(x10 >> 8)
    out[outOff + 2] = (byte)x32
    out[outOff + 3] = (byte)(x32 >> 8)
    out[outOff + 4] = (byte)x54
    out[outOff + 5] = (byte)(x54 >> 8)
    out[outOff + 6] = (byte)x76
    out[outOff + 7] = (byte)(x76 >> 8)
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    int x76, x54, x32, x10
    x76 = ((in[inOff + 7] & 0xff) << 8) + (in[inOff + 6] & 0xff)
    x54 = ((in[inOff + 5] & 0xff) << 8) + (in[inOff + 4] & 0xff)
    x32 = ((in[inOff + 3] & 0xff) << 8) + (in[inOff + 2] & 0xff)
    x10 = ((in[inOff + 1] & 0xff) << 8) + (in[inOff + 0] & 0xff)
    var i = 60
    while (i >= 44) {
        x76 = rotateWordLeft(x76, 11) - ((x10 & ~x54) + (x32 & x54) + workingKey[i+3])
        x54 = rotateWordLeft(x54, 13) - ((x76 & ~x32) + (x10 & x32) + workingKey[i+2])
        x32 = rotateWordLeft(x32, 14) - ((x54 & ~x10) + (x76 & x10) + workingKey[i+1])
        x10 = rotateWordLeft(x10, 15) - ((x32 & ~x76) + (x54 & x76) + workingKey[i  ])
        i -= 4
    }
    x76 -= workingKey[x54 & 63]
    x54 -= workingKey[x32 & 63]
    x32 -= workingKey[x10 & 63]
    x10 -= workingKey[x76 & 63]
    var i = 40
    while (i >= 20) {
        x76 = rotateWordLeft(x76, 11) - ((x10 & ~x54) + (x32 & x54) + workingKey[i+3])
        x54 = rotateWordLeft(x54, 13) - ((x76 & ~x32) + (x10 & x32) + workingKey[i+2])
        x32 = rotateWordLeft(x32, 14) - ((x54 & ~x10) + (x76 & x10) + workingKey[i+1])
        x10 = rotateWordLeft(x10, 15) - ((x32 & ~x76) + (x54 & x76) + workingKey[i  ])
        i -= 4
    }
    x76 -= workingKey[x54 & 63]
    x54 -= workingKey[x32 & 63]
    x32 -= workingKey[x10 & 63]
    x10 -= workingKey[x76 & 63]
    var i = 16
    while (i >= 0) {
        x76 = rotateWordLeft(x76, 11) - ((x10 & ~x54) + (x32 & x54) + workingKey[i+3])
        x54 = rotateWordLeft(x54, 13) - ((x76 & ~x32) + (x10 & x32) + workingKey[i+2])
        x32 = rotateWordLeft(x32, 14) - ((x54 & ~x10) + (x76 & x10) + workingKey[i+1])
        x10 = rotateWordLeft(x10, 15) - ((x32 & ~x76) + (x54 & x76) + workingKey[i  ])
        i -= 4
    }
    out[outOff + 0] = (byte)x10
    out[outOff + 1] = (byte)(x10 >> 8)
    out[outOff + 2] = (byte)x32
    out[outOff + 3] = (byte)(x32 >> 8)
    out[outOff + 4] = (byte)x54
    out[outOff + 5] = (byte)(x54 >> 8)
    out[outOff + 6] = (byte)x76
    out[outOff + 7] = (byte)(x76 >> 8)
    }

}