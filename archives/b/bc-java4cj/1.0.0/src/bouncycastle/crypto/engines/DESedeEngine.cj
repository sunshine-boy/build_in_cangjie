// DESedeEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.DESedeEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class that {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("invalid parameter passed to DESede init - " + params.type.getName()) {
    }
    let keyMaster: Array<Int8> = ((KeyParameter)params).getKey()
    if (keyMaster.size != 24 && keyMaster.size != 16)        {
            throw new IllegalArgumentException("key size must be 16 or 24 bytes.") {
    }
    this.forEncryption = encrypting
    let key1: Array<Int8> = Array<Int8>(8)
    Array::copyOf(keyMaster,  key1.size)
    workingKey1 = generateWorkingKey(encrypting, key1)
    let key2: Array<Int8> = Array<Int8>(8)
    Array::copyOf(keyMaster,  key2.size)
    workingKey2 = generateWorkingKey(!encrypting, key2)
    if (keyMaster.size == 24)        {
            byte[] key3 = new byte[8];
            Array::copyOf(keyMaster,  key3.size);
            workingKey3 = generateWorkingKey(encrypting, key3) {
    }
    else    // 16 byte key        {
            workingKey3 = workingKey1;
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), bitsOfSecurity(), params, Utils.getPurpose(forEncryption)))
    }

    public func getAlgorithmName(): String {
    return "DESede"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey1 == null)        {
            throw new IllegalStateException("DESede engine not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    let temp: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    if (forEncryption)        {
            desFunc(workingKey1, in, inOff, temp, 0);
            desFunc(workingKey2, temp, 0, temp, 0);
            desFunc(workingKey3, temp, 0, out, outOff) {
    }
    else        {
            desFunc(workingKey3, in, inOff, temp, 0);
            desFunc(workingKey2, temp, 0, temp, 0);
            desFunc(workingKey1, temp, 0, out, outOff);
        }
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func bitsOfSecurity(): Int64 {
    if (workingKey1 != null && workingKey1 == workingKey3) {
        return 80
    }
    return 112
    }

}