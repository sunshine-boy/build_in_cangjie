// VMPCEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.VMPCEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class VMPCEngine {

    public func getAlgorithmName(): String {
    return "VMPC"
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof ParametersWithIV))        {
            throw new IllegalArgumentException(
                "VMPC init parameters must include an IV") {
    }
    let ivParams: ParametersWithIV = (params as ParametersWithIV)
    if (!(ivParams.getParameters() instanceof KeyParameter))        {
            throw new IllegalArgumentException(
                "VMPC init parameters must include a key") {
    }
    let key: KeyParameter = (ivParams.getParameters() as KeyParameter)
    this.workingIV = ivParams.getIV()
    if (workingIV == null || workingIV.size < 1 || workingIV.size > 768)        {
            throw new IllegalArgumentException("VMPC requires 1 to 768 bytes of IV") {
    }
    this.workingKey = key.getKey()
    initKey(this.workingKey, this.workingIV)
    (if(CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(),            (workingKey.size >= 32)) { 256 } else { workingKey.size * 8, params, Utils.getPurpose(forEncryption))) })
    }

    public func initKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    s = 0
    P = new byte[256]
    for (i in 0..256) {
        P[i] = (byte) i
    }
    for (m in 0..768) {
        s = P[(s + P[m & 0xff] + keyBytes[m % keyBytes.size]) & 0xff]
        let temp: Int8 = P[m & 0xff]
        P[m & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
    }
    for (m in 0..768) {
        s = P[(s + P[m & 0xff] + ivBytes[m % ivBytes.size]) & 0xff]
        let temp: Int8 = P[m & 0xff]
        P[m & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
    }
    n = 0
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..len) {
        s = P[(s + P[n & 0xff]) & 0xff]
        let z: Int8 = P[(P[(P[s & 0xff]) & 0xff] + 1) & 0xff]
        // encryption
        / encryption            byte temp = P[n & 0xff]
        P[n & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
        n = (byte) ((n + 1) & 0xff)
        // xor
        // xor
        out[i + outOff] = (byte) (in[i + inOff] ^ z)
    }
    return len
    }

    public func reset() {
    initKey(this.workingKey, this.workingIV)
    }

    public func returnByte(in: Int8): Int8 {
    s = P[(s + P[n & 0xff]) & 0xff]
    let z: Int8 = P[(P[(P[s & 0xff]) & 0xff] + 1) & 0xff]
    // encryption
    cryption        byte temp = P[n & 0xff]
    P[n & 0xff] = P[s & 0xff]
    P[s & 0xff] = temp
    n = (byte) ((n + 1) & 0xff)
    // xor
    // xor
    return (in ^ z).toInt8()
    }

}