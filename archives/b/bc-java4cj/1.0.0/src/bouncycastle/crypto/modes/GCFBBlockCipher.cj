// GCFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.GCFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::ParametersWithSBox

class GCFBBlockCipher {

    public func init(forEncryption: Bool, params: CipherParameters) {
    counter = 0
    cfbEngine.init(forEncryption, params)
    var iv: Array<Int8>? = null
    this.forEncryption = forEncryption
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParams = (ParametersWithIV)params;
            params = ivParams.getParameters();
            iv = ivParams.getIV() {
    }
    if (params instanceof ParametersWithRandom)        {
            params = ((ParametersWithRandom)params).getParameters() {
    }
    if (params instanceof ParametersWithSBox)        {
            params = ((ParametersWithSBox)params).getParameters() {
    }
    key = (KeyParameter)params
    // Pick up key/IV from parameters or most recent parameters
    ameters */        if (key == null && initParams != null)        {
            key = (KeyParameter)initParams.getParameters();
        }
    if (iv == null && initParams != null)        {
            iv = initParams.getIV() {
    }
    else        {
            iv = cfbEngine.getCurrentIV();
        }
    // Save the initParameters
    ameters */        initParams = new ParametersWithIV(key, iv)
    }

    public func getAlgorithmName(): String {
    let name: String = cfbEngine.getAlgorithmName()
    return name.slice(0, name.indexOf('/')) + "/G" + name.slice(name.indexOf('/') + 1)
    }

    public func getBlockSize(): Int64 {
    return cfbEngine.getBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    this.processBytes(in, inOff, cfbEngine.getBlockSize(), out, outOff)
    return cfbEngine.getBlockSize()
    }

    public func calculateByte(b: Int8): Int8 {
    if (counter > 0 && (counter & 1023) == 0)        {
            BlockCipher base = cfbEngine.getUnderlyingCipher();

            base.init(false, key);

            byte[] nextKey = new byte[32];
            int blockSize = base.getBlockSize();

            for (int i = 0; i < nextKey.size; i += blockSize)
            {
                base.processBlock(C, i, nextKey, i);
            }

            key = new KeyParameter(nextKey);

            base.init(true, key);

            byte[] iv = cfbEngine.getCurrentIV();

            base.processBlock(iv, 0, iv, 0);

            cfbEngine.init(forEncryption, new ParametersWithIV(key, iv)) {
    }
    counter++
    return cfbEngine.calculateByte(b)
    }

    public func reset() {
    counter = 0
    if (initParams != null)        {
            key = (KeyParameter)initParams.getParameters();
            cfbEngine.init(forEncryption, initParams) {
    }
    else        {
            cfbEngine.reset();
        }
    }

}