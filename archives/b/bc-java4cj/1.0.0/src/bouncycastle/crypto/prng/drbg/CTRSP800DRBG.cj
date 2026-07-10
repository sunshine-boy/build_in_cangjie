// CTRSP800DRBG.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.drbg.CTRSP800DRBG
// 模块: bouncycastle::crypto::prng::drbg

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::prng::EntropySource
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::encoders::Hex

class CTRSP800DRBG {

    public func CTR_DRBG_Instantiate_algorithm(entropy: Array<Int8>, nonce: Array<Int8>, personalisationString: Array<Int8>) {
    let seedMaterial: Array<Int8> = Arrays.concatenate(entropy, nonce, personalisationString)
    let seed: Array<Int8> = Block_Cipher_df(seedMaterial, _seedLength)
    let outlen: Int64 = _engine.getBlockSize()
    _Key = new byte[(_keySizeInBits + 7) / 8]
    _V = new byte[outlen]
    // _Key & _V are modified by this call
    this call        CTR_DRBG_Update(seed, _Key, _V)
    _reseedCounter = 1
    }

    public func CTR_DRBG_Update(seed: Array<Int8>, key: Array<Int8>, v: Array<Int8>) {
    let temp: Array<Int8> = Array<Int8>(seed.size)
    let outputBlock: Array<Int8> = Array<Int8>(_engine.getBlockSize())
    let i: Int64 = 0
    let outLen: Int64 = _engine.getBlockSize()
    _engine.init(true, new KeyParameter(expandKey(key)))
    while (i*outLen < seed.size)        {
            addOneTo(v);
            _engine.processBlock(v, 0, outputBlock, 0);

            int bytesToCopy = ((temp.size - i * outLen) > outLen)
                    ? outLen : (temp.size - i * outLen);
            
            System.arraycopy(outputBlock, 0, temp, i * outLen, bytesToCopy) {
        ++i
    }
    Bytes.xorTo(seed.size, seed, temp)
    Array::copyOf(temp,  key.size)
    Array::copyOf(temp,  v.size)
    }

    public func CTR_DRBG_Reseed_algorithm(additionalInput: Array<Int8>) {
    let seedMaterial: Array<Int8> = Arrays.concatenate(getEntropy(), additionalInput)
    seedMaterial = Block_Cipher_df(seedMaterial, _seedLength)
    CTR_DRBG_Update(seedMaterial, _Key, _V)
    _reseedCounter = 1
    }

    public func addOneTo(longer: Array<Int8>) {
    let carry: Int64 = 1
    for (i in 0..= longer.size) {
        // warning        {
            int res = (longer[longer.length - i] & 0xff) + carry;
            carry = (res > 0xff) ? 1 : 0;
            longer[longer.length - i] = (byte)res;
    }
    }

    public func getEntropy(): Array<Int8> {
    let entropy: Array<Int8> = _entropySource.getEntropy()
    if (entropy.size < (_securityStrength + 7) / 8)        {
            throw new IllegalStateException("Insufficient entropy provided by entropy source") {
    }
    return entropy
    }

    public func Block_Cipher_df(inputString: Array<Int8>, bitLength: Int64): Array<Int8> {
    let outLen: Int64 = _engine.getBlockSize()
    let L: Int64 = inputString.size
    // already in bytes
    let N: Int64 = bitLength / 8
    // 4 S = L || N || inputstring || 0x80
    || 0x80        int sLen = 4 + 4 + L + 1
    let blockLen: Int64 = ((sLen + outLen - 1) / outLen) * outLen
    let S: Array<Int8> = Array<Int8>(blockLen)
    copyIntToByteArray(S, L, 0)
    copyIntToByteArray(S, N, 4)
    Array::copyOf(inputString,  L)
    S[8 + L] = (byte)0x80
    // S already padded with zeros
    th zeros        byte[] temp = new byte[_keySizeInBits / 8 + outLen]
    let bccOut: Array<Int8> = Array<Int8>(outLen)
    let IV: Array<Int8> = Array<Int8>(outLen)
    let i: Int64 = 0
    let K: Array<Int8> = Array<Int8>(_keySizeInBits / 8)
    Array::copyOf(K_BITS,  K.size)
    while (i*outLen*8 < _keySizeInBits + outLen *8)        {
            copyIntToByteArray(IV, i, 0);
            BCC(bccOut, K, IV, S);

            int bytesToCopy = ((temp.size - i * outLen) > outLen)
                    ? outLen
                    : (temp.size - i * outLen);
            
            System.arraycopy(bccOut, 0, temp, i * outLen, bytesToCopy) {
        ++i
    }
    let X: Array<Int8> = Array<Int8>(outLen)
    Array::copyOf(temp,  K.size)
    Array::copyOf(temp,  X.size)
    temp = new byte[bitLength / 8]
    i = 0
    _engine.init(true, new KeyParameter(expandKey(K)))
    while (i * outLen < temp.size)        {
            _engine.processBlock(X, 0, X, 0);

            int bytesToCopy = ((temp.size - i * outLen) > outLen)
                    ? outLen
                    : (temp.size - i * outLen);

            System.arraycopy(X, 0, temp, i * outLen, bytesToCopy) {
        i++
    }
    return temp
    }

    public func BCC(bccOut: Array<Int8>, k: Array<Int8>, iV: Array<Int8>, data: Array<Int8>) {
    let blockSize: Int64 = _engine.getBlockSize()
    let chainingValue: Array<Int8> = Array<Int8>(blockSize)
    // initial values = 0
    let n: Int64 = data.size / blockSize
    let inputBlock: Array<Int8> = Array<Int8>(blockSize)
    _engine.init(true, new KeyParameter(expandKey(k)))
    _engine.processBlock(iV, 0, chainingValue, 0)
    for (i in 0..n) {
        Bytes.xor(blockSize, chainingValue, 0, data, i * blockSize, inputBlock, 0)
        _engine.processBlock(inputBlock, 0, chainingValue, 0)
    }
    Array::copyOf(chainingValue,  bccOut.size)
    }

    public func copyIntToByteArray(buf: Array<Int8>, value: Int64, offSet: Int64) {
    buf[offSet + 0] = ((byte)(value >> 24))
    buf[offSet + 1] = ((byte)(value >> 16))
    buf[offSet + 2] = ((byte)(value >> 8))
    buf[offSet + 3] = ((byte)(value))
    }

    public func getBlockSize(): Int64 {
    return _V.size * 8
    }

    public func generate(output: Array<Int8>, additionalInput: Array<Int8>, predictionResistant: Bool): Int64 {
    if (_isTDEA)        {
            if (_reseedCounter > TDEA_RESEED_MAX)
            {
                return -1;
            }

            if (Utils.isTooLarge(output, TDEA_MAX_BITS_REQUEST / 8))
            {
                throw new IllegalArgumentException("Number of bits per request limited to " + TDEA_MAX_BITS_REQUEST) {
        ;
            }
    }
    else        {
            if (_reseedCounter > AES_RESEED_MAX)
            {
                return -1;
            }

            if (Utils.isTooLarge(output, AES_MAX_BITS_REQUEST / 8))
            {
                throw new IllegalArgumentException("Number of bits per request limited to " + AES_MAX_BITS_REQUEST);
            }
        }
    if (predictionResistant)        {
            CTR_DRBG_Reseed_algorithm(additionalInput) {
        ;
            additionalInput = null
    }
    if (additionalInput != null)        {
            additionalInput = Block_Cipher_df(additionalInput, _seedLength);
            CTR_DRBG_Update(additionalInput, _Key, _V) {
    }
    else        {
            additionalInput = new byte[_seedLength / 8];
        }
    let out: Array<Int8> = Array<Int8>(_V.size)
    _engine.init(true, new KeyParameter(expandKey(_Key)))
    for (i in 0..= output.size / out.size) {
        let bytesToCopy: Int64 = (if(((output.size - i * out.size) > out.size)) { out.size } else { (output.size - i * _V.size) })
        if (bytesToCopy != 0)            {
                addOneTo(_V);

                _engine.processBlock(_V, 0, out, 0);

                System.arraycopy(out, 0, output, i * out.size, bytesToCopy) {
        }
    }
    CTR_DRBG_Update(additionalInput, _Key, _V)
    _reseedCounter++
    return output.size * 8
    }

    public func reseed(additionalInput: Array<Int8>) {
    CTR_DRBG_Reseed_algorithm(additionalInput)
    }

    public func isTDEA(cipher: BlockCipher): Bool {
    return cipher.getAlgorithmName().equals("DESede") || cipher.getAlgorithmName().equals("TDEA")
    }

    public func getMaxSecurityStrength(cipher: BlockCipher, keySizeInBits: Int64): Int64 {
    if (isTDEA(cipher) && keySizeInBits == 168) {
        return 112
    }
    if (cipher.getAlgorithmName().equals("AES")) {
        return keySizeInBits
    }
    return -1
    }

    public func padKey(keyMaster: Array<Int8>, keyOff: Int64, tmp: Array<Int8>, tmpOff: Int64) {
    tmp[tmpOff + 0] = (byte)(keyMaster[keyOff + 0] & 0xfe)
    tmp[tmpOff + 1] = (byte)((keyMaster[keyOff + 0] << 7) | ((keyMaster[keyOff + 1] & 0xfc) >>> 1))
    tmp[tmpOff + 2] = (byte)((keyMaster[keyOff + 1] << 6) | ((keyMaster[keyOff + 2] & 0xf8) >>> 2))
    tmp[tmpOff + 3] = (byte)((keyMaster[keyOff + 2] << 5) | ((keyMaster[keyOff + 3] & 0xf0) >>> 3))
    tmp[tmpOff + 4] = (byte)((keyMaster[keyOff + 3] << 4) | ((keyMaster[keyOff + 4] & 0xe0) >>> 4))
    tmp[tmpOff + 5] = (byte)((keyMaster[keyOff + 4] << 3) | ((keyMaster[keyOff + 5] & 0xc0) >>> 5))
    tmp[tmpOff + 6] = (byte)((keyMaster[keyOff + 5] << 2) | ((keyMaster[keyOff + 6] & 0x80) >>> 6))
    tmp[tmpOff + 7] = (byte)(keyMaster[keyOff + 6] << 1)
    for (i in 0..= tmpOff + 7) {
        let b: Int64 = tmp[i]
        tmp[i] = (byte)((b & 0xfe) |                            ((((b >> 1) ^                            (b >> 2) ^                            (b >> 3) ^                            (b >> 4) ^                            (b >> 5) ^                            (b >> 6) ^                            (b >> 7)) ^ 0x01) & 0x01))
    }
    }

}