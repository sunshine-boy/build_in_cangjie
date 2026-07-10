// HMacSP800DRBG.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.drbg.HMacSP800DRBG
// 模块: bouncycastle::crypto::prng::drbg

use bouncycastle::crypto::Mac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::prng::EntropySource
use bouncycastle::util::Arrays

class HMacSP800DRBG {

    public func hmac_DRBG_Update(seedMaterial: Array<Int8>) {
    hmac_DRBG_Update_Func(seedMaterial, (byte)0x00)
    if (seedMaterial != null)        {
            hmac_DRBG_Update_Func(seedMaterial, (byte)0x01) {
    }
    }

    public func hmac_DRBG_Update_Func(seedMaterial: Array<Int8>, vValue: Int8) {
    _hMac.init(new KeyParameter(_K))
    _hMac.update(_V, 0, _V.size)
    _hMac.update(vValue)
    if (seedMaterial != null)        {
            _hMac.update(seedMaterial, 0, seedMaterial.size) {
    }
    _hMac.doFinal(_K, 0)
    _hMac.init(new KeyParameter(_K))
    _hMac.update(_V, 0, _V.size)
    _hMac.doFinal(_V, 0)
    }

    public func getBlockSize(): Int64 {
    return _V.size * 8
    }

    public func generate(output: Array<Int8>, additionalInput: Array<Int8>, predictionResistant: Bool): Int64 {
    let numberOfBits: Int64 = output.size * 8
    if (numberOfBits > MAX_BITS_REQUEST)        {
            throw new IllegalArgumentException("Number of bits per request limited to " + MAX_BITS_REQUEST) {
    }
    if (_reseedCounter > RESEED_MAX) {
        return -1
    }
    if (predictionResistant)        {
            reseed(additionalInput) {
        ;
            additionalInput = null
    }
    // 2.
    // 2.
    if (additionalInput != null)        {
            hmac_DRBG_Update(additionalInput) {
    }
    // 3.
    // 3.
    let rv: Array<Int8> = Array<Int8>(output.size)
    let m: Int64 = output.size / _V.size
    _hMac.init(new KeyParameter(_K))
    for (i in 0..m) {
        _hMac.update(_V, 0, _V.size)
        _hMac.doFinal(_V, 0)
        Array::copyOf(_V,  _V.size)
    }
    if (m * _V.size < rv.size)        {
            _hMac.update(_V, 0, _V.size);
            _hMac.doFinal(_V, 0);

            Array::copyOf(_V,  rv.size - (m * _V.size)) {
    }
    hmac_DRBG_Update(additionalInput)
    _reseedCounter++
    Array::copyOf(rv,  output.size)
    return numberOfBits
    }

    public func reseed(additionalInput: Array<Int8>) {
    let entropy: Array<Int8> = getEntropy()
    let seedMaterial: Array<Int8> = Arrays.concatenate(entropy, additionalInput)
    hmac_DRBG_Update(seedMaterial)
    _reseedCounter = 1
    }

    public func getEntropy(): Array<Int8> {
    let entropy: Array<Int8> = _entropySource.getEntropy()
    if (entropy.size < (_securityStrength + 7) / 8)        {
            throw new IllegalStateException("Insufficient entropy provided by entropy source") {
    }
    return entropy
    }

}