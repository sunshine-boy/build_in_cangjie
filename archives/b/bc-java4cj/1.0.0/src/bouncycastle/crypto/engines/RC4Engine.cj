// RC4Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RC4Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class RC4Engine {

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            /* 
             * RC4 encryption and decryption is completely
             * symmetrical, so the 'forEncryption' is 
             * irrelevant.
             */
            this.workingKey = ((KeyParameter)params).getKey();
            this.forEncryption = forEncryption;
            setKey(workingKey);

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), 20, params, Utils.getPurpose(forEncryption))) {
        ;

            return
    }
    throw new IllegalArgumentException("invalid parameter passed to RC4 init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "RC4"
    }

    public func returnByte(in: Int8): Int8 {
    x = (x + 1) & 0xff
    y = (engineState[x] + y) & 0xff
    // swap
    // swap
    let tmp: Int8 = engineState[x]
    engineState[x] = engineState[y]
    engineState[y] = tmp
    // xor
    // xor
    return (in ^ engineState[(engineState[x] + engineState[y]) & 0xff]).toInt8()
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..len) {
        x = (x + 1) & 0xff
        y = (engineState[x] + y) & 0xff
        // swap
        // swap
        let tmp: Int8 = engineState[x]
        engineState[x] = engineState[y]
        engineState[y] = tmp
        // xor
        // xor
        out[i+outOff] = (byte)(in[i + inOff]                    ^ engineState[(engineState[x] + engineState[y]) & 0xff])
    }
    return len
    }

    public func reset() {
    setKey(workingKey)
    }

    public func setKey(keyBytes: Array<Int8>) {
    workingKey = keyBytes
    // System.out.println("the key length is ; "+ workingKey.length);
    .length);        x = 0;        y = 0;        if (engineState == null)        {
            engineState = new byte[STATE_LENGTH];
        }
    // reset the state of the engine
    he engine        for (int i=0
    i < STATE_LENGTH
    i++)        {
            engineState[i] = (byte)i;
        }
    let i1: Int64 = 0;        int i2 = 0;        for (int i=0
    i < STATE_LENGTH
    i++)        {
            i2 = ((keyBytes[i1] & 0xff) + engineState[i] + i2) & 0xff;
            // do the byte-swap inline
            byte tmp = engineState[i];
            engineState[i] = engineState[i2];
            engineState[i2] = tmp;
            i1 = (i1+1) % keyBytes.size; 
        }
    }

}