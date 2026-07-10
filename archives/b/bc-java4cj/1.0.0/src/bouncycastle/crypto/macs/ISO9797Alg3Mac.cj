// ISO9797Alg3Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.ISO9797Alg3Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::BlockCipherPadding
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class must {

    public func getAlgorithmName(): String {
    return "ISO9797Alg3"
    }

    public func init(params: CipherParameters) {
    reset()
    if (!(params instanceof KeyParameter || params instanceof ParametersWithIV))        {
            throw new IllegalArgumentException(
                    "params must be an instance of KeyParameter or ParametersWithIV") {
    }
    // KeyParameter must contain a double or triple length DES key,
    // however the underlying cipher is a single DES. The middle and
    // right key are used only in the final step.
    DES key,ddle andal step.        KeyParameter kp
    if (params instanceof KeyParameter)        {
            kp = (KeyParameter) {
        params
    }
    else        {
            kp = (KeyParameter)((ParametersWithIV)params).getParameters();
        }
    var key1: KeyParameter
    let keyvalue: Array<Int8> = kp.getKey()
    if (keyvalue.size == 16)        { // Double length DES key
            key1 = new KeyParameter(keyvalue, 0, 8);
            this.lastKey2 = new KeyParameter(keyvalue, 8, 8) {
        ;
            this.lastKey3 = key1
    }
    else if (keyvalue.size == 24)        { // Triple length DES key
            key1 = new KeyParameter(keyvalue, 0, 8);
            this.lastKey2 = new KeyParameter(keyvalue, 8, 8);
            this.lastKey3 = new KeyParameter(keyvalue, 16, 8);
        }
    else        {
            throw new IllegalArgumentException(
                    "Key must be either 112 or 168 bit long");
        }
    if (params instanceof ParametersWithIV)        {
            cipher.init(true, new ParametersWithIV(key1, ((ParametersWithIV)params).getIV())) {
    }
    else        {
            cipher.init(true, key1);
        }
    }

    public func getMacSize(): Int64 {
    return macSize
    }

    public func update(in: Int8) {
    if (bufOff == buf.size)        {
            cipher.processBlock(buf, 0, mac, 0) {
        ;
            bufOff = 0
    }
    buf[bufOff++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let blockSize: Int64 = cipher.getBlockSize()
    if (padding == null)        {
            //
            // pad with zeroes
            //
            while (bufOff < blockSize) {
        buf[bufOff] = 0;
                bufOff++;
            }
    }
    else        {
            if (bufOff == blockSize)
            {
                cipher.processBlock(buf, 0, mac, 0);
                bufOff = 0;
            }
            
            padding.addPadding(buf, bufOff);
        }
    cipher.processBlock(buf, 0, mac, 0)
    // Added to code from base class
    ase class        DESEngine deseng = new DESEngine()
    deseng.init(false, this.lastKey2)
    deseng.processBlock(mac, 0, mac, 0)
    deseng.init(true, this.lastKey3)
    deseng.processBlock(mac, 0, mac, 0)
    // ****
    // ****
    Array::copyOf(mac,  macSize)
    reset()
    return macSize
    }

    public func reset() {
    // * clean the buffer.
    // for (int i = 0; i < buf.length; i++)        {
            buf[i] = 0;
        }
    bufOff = 0
    // * reset the underlying cipher.
    ipher.         */        cipher.reset()
    }

}