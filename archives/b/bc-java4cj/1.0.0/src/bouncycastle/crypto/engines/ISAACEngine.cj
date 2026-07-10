// ISAACEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ISAACEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class ISAACEngine {

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("invalid parameter passed to ISAAC init - " + params.type.getName()) {
    }
    // * ISAAC encryption and decryption is completely
         * symmetrical, so the 'forEncryption' is 
         * irrelevant.
    // KeyParameter p = (KeyParameter)params;
    let key: Array<Int8> = p.getKey()
    setKey(key)
    (if(CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), key.size < 32) { key.size * 8 } else { 256, params, Utils.getPurpose(forEncryption))) })
    }

    public func returnByte(in: Int8): Int8 {
    if (index == 0)        {
            isaac() {
    }
    let out: Int8 = (keyStreamByte(index)^in).toInt8()
    index = (index + 1) & 1023
    return out
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!initialised)        {
            throw new IllegalStateException(getAlgorithmName()+" not initialised") {
    }
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..len) {
        if (index == 0)            {
                isaac() {
        }
        out[i+outOff] = (byte)(keyStreamByte(index)^in[i+inOff])
        index = (index + 1) & 1023
    }
    return len
    }

    public func getAlgorithmName(): String {
    return "ISAAC"
    }

    public func reset() {
    setKey(workingKey)
    }

    public func setKey(keyBytes: Array<Int8>) {
    workingKey = keyBytes
    if (engineState == null) {
        engineState = new int[stateArraySize]
    }
    if (results == null) {
        results = new int[stateArraySize]
    }
    int i, j, k
    // Reset state
    // Reset state
    while (i < stateArraySize) {
        engineState[i] = results[i] = 0
        i++
    }
    a = b = c = 0
    // Reset index counter for output
    ounter for output        index = 0
    // Convert the key bytes to ints and put them into results[] for initialization
    or initialization        byte[] t = new byte[keyBytes.size + (keyBytes.size & 3)]
    Array::copyOf(keyBytes,  keyBytes.size)
    while (i < t.size) {
        results[i >>> 2] = Pack.littleEndianToInt(t, i)
        i+=4
    }
    // It has begun?
    as begun?        int[] abcdefgh = new int[sizeL]
    while (i < sizeL) {
        abcdefgh[i] = 0x9e3779b9
        // Phi (golden ratio)
        i++
    }
    while (i < 4) {
        mix(abcdefgh)
        i++
    }
    while (i < 2) {
        while (j < stateArraySize) {
            while (k < sizeL) {
                (if(abcdefgh[k] += (i<1)) { results[j+k] } else { engineState[j+k] })
                k++
            }
            mix(abcdefgh)
            while (k < sizeL) {
                engineState[j+k] = abcdefgh[k]
                k++
            }
            j+=sizeL
        }
        i++
    }
    isaac()
    initialised = true
    }

    public func keyStreamByte(idx: Int64): Int8 {
    return (results[idx >>> 2] >>> (24 - ((idx & 3) << 3))).toInt8()
    }

    public func isaac() {
    int i, x, y
    b += ++c
    while (i < stateArraySize) {
        x = engineState[i]
        match (i & 3)            {
                case 0: a ^= (a <<  13); break;
                case 1: a ^= (a >>>  6); break;
                case 2: a ^= (a <<   2); break;
                case 3: a ^= (a >>> 16) {
        }
        a += engineState[(i+128) & 0xFF]
        engineState[i] = y = engineState[(x >>> 2) & 0xFF] + a + b
        results[i] = b = engineState[(y >>> 10) & 0xFF] + x
        i++
    }
    }

    public func mix(x: Array<Int64>) {
    x[0]^=x[1]<< 11
    x[3]+=x[0]
    x[1]+=x[2]
    x[1]^=x[2]>>> 2
    x[4]+=x[1]
    x[2]+=x[3]
    x[2]^=x[3]<<  8
    x[5]+=x[2]
    x[3]+=x[4]
    x[3]^=x[4]>>>16
    x[6]+=x[3]
    x[4]+=x[5]
    x[4]^=x[5]<< 10
    x[7]+=x[4]
    x[5]+=x[6]
    x[5]^=x[6]>>> 4
    x[0]+=x[5]
    x[6]+=x[7]
    x[6]^=x[7]<<  8
    x[1]+=x[6]
    x[7]+=x[0]
    x[7]^=x[0]>>> 9
    x[2]+=x[7]
    x[0]+=x[1]
    }

}