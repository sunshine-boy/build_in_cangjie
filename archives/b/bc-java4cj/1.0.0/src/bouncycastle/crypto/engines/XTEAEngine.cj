// XTEAEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.XTEAEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class XTEAEngine {

    public func getAlgorithmName(): String {
    return "XTEA"
    }

    public func getBlockSize(): Int64 {
    return block_size
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("invalid parameter passed to TEA init - " + params.type.getName()) {
    }
    _forEncryption = forEncryption
    _initialised = true
    let p: KeyParameter = (params as KeyParameter)
    setKey(p.getKey())
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                    this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!_initialised)        {
            throw new IllegalStateException(getAlgorithmName()+" not initialised") {
    }
    if ((inOff + block_size) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + block_size) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    return (if((_forEncryption)) { encryptBlock(in, inOff, out, outOff) } else { decryptBlock(in, inOff, out, outOff) })
    }

    public func reset() {
    }

    public func setKey(key: Array<Int8>) {
    if (key.size != 16)         {
            throw new IllegalArgumentException("Key size must be 128 bits.") {
    }
    int i, j
    while (i < 4) {
        _S[i] = bytesToInt(key, j)
        i++,j+=4
    }
    while (i < rounds) {
        _sum0[i] = (j + _S[j & 3])
        j += delta
        _sum1[i] = (j + _S[j >>> 11 & 3])
        i++
    }
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    // Pack bytes into integers
    integers        int v0 = bytesToInt(in, inOff)
    let v1: Int64 = bytesToInt(in, inOff + 4)
    for (i in 0..rounds) {
        v0    += ((v1 << 4 ^ v1 >>> 5) + v1) ^ _sum0[i]
        v1    += ((v0 << 4 ^ v0 >>> 5) + v0) ^ _sum1[i]
    }
    unpackInt(v0, out, outOff)
    unpackInt(v1, out, outOff + 4)
    return block_size
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    // Pack bytes into integers
    integers        int v0 = bytesToInt(in, inOff)
    let v1: Int64 = bytesToInt(in, inOff + 4)
    var i = rounds-1
    while (i >= 0) {
        v1  -= ((v0 << 4 ^ v0 >>> 5) + v0) ^ _sum1[i]
        v0  -= ((v1 << 4 ^ v1 >>> 5) + v1) ^ _sum0[i]
        i--
    }
    unpackInt(v0, out, outOff)
    unpackInt(v1, out, outOff + 4)
    return block_size
    }

    public func bytesToInt(in: Array<Int8>, inOff: Int64): Int64 {
    return ((in[inOff++]) << 24) |                 ((in[inOff++] & 255) << 16) |                 ((in[inOff++] & 255) <<  8) |                 ((in[inOff] & 255))
    }

    public func unpackInt(v: Int64, out: Array<Int8>, outOff: Int64) {
    out[outOff++] = (byte)(v >>> 24)
    out[outOff++] = (byte)(v >>> 16)
    out[outOff++] = (byte)(v >>>  8)
    out[outOff  ] = (byte)v
    }

}