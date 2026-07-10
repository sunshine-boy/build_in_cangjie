// VMPCMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.VMPCMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV

class VMPCMac {

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    // Execute the Post-Processing Phase
    ng Phase        for (int r = 1; r < 25; r++)        {
            s = P[(s + P[n & 0xff]) & 0xff];

            x4 = P[(x4 + x3 + r) & 0xff];
            x3 = P[(x3 + x2 + r) & 0xff];
            x2 = P[(x2 + x1 + r) & 0xff];
            x1 = P[(x1 + s + r) & 0xff];
            T[g & 0x1f] = (byte) (T[g & 0x1f] ^ x1);
            T[(g + 1) & 0x1f] = (byte) (T[(g + 1) & 0x1f] ^ x2);
            T[(g + 2) & 0x1f] = (byte) (T[(g + 2) & 0x1f] ^ x3);
            T[(g + 3) & 0x1f] = (byte) (T[(g + 3) & 0x1f] ^ x4);
            g = (byte) ((g + 4) & 0x1f);

            byte temp = P[n & 0xff];
            P[n & 0xff] = P[s & 0xff];
            P[s & 0xff] = temp;
            n = (byte) ((n + 1) & 0xff);
        }
    // Input T to the IV-phase of the VMPC KSA
    VMPC KSA        for (int m = 0; m < 768; m++)        {
            s = P[(s + P[m & 0xff] + T[m & 0x1f]) & 0xff];
            byte temp = P[m & 0xff];
            P[m & 0xff] = P[s & 0xff];
            P[s & 0xff] = temp;
        }
    // Store 20 new outputs of the VMPC Stream Cipher in table M
    n table M        byte[] M = new byte[20]
    for (i in 0..20) {
        s = P[(s + P[i & 0xff]) & 0xff]
        M[i] = P[(P[(P[s & 0xff]) & 0xff] + 1) & 0xff]
        let temp: Int8 = P[i & 0xff]
        P[i & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
    }
    Array::copyOf(M,  M.size)
    reset()
    return M.size
    }

    public func getAlgorithmName(): String {
    return "VMPC-MAC"
    }

    public func getMacSize(): Int64 {
    return 20
    }

    public func init(params: CipherParameters) {
    if (!(params instanceof ParametersWithIV))        {
            throw new IllegalArgumentException(
                "VMPC-MAC Init parameters must include an IV") {
    }
    let ivParams: ParametersWithIV = (params as ParametersWithIV)
    let key: KeyParameter = (ivParams.getParameters() as KeyParameter)
    if (!(ivParams.getParameters() instanceof KeyParameter))        {
            throw new IllegalArgumentException(
                "VMPC-MAC Init parameters must include a key") {
    }
    this.workingIV = ivParams.getIV()
    if (workingIV == null || workingIV.size < 1 || workingIV.size > 768)        {
            throw new IllegalArgumentException(
                "VMPC-MAC requires 1 to 768 bytes of IV") {
    }
    this.workingKey = key.getKey()
    reset()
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

    public func reset() {
    initKey(this.workingKey, this.workingIV)
    g = x1 = x2 = x3 = x4 = n = 0
    T = new byte[32]
    for (i in 0..32) {
        T[i] = 0
    }
    }

    public func update(in: Int8) {
    s = P[(s + P[n & 0xff]) & 0xff]
    let c: Int8 = (in ^ P[(P[(P[s & 0xff]) & 0xff] + 1) & 0xff]).toInt8()
    x4 = P[(x4 + x3) & 0xff]
    x3 = P[(x3 + x2) & 0xff]
    x2 = P[(x2 + x1) & 0xff]
    x1 = P[(x1 + s + c) & 0xff]
    T[g & 0x1f] = (byte) (T[g & 0x1f] ^ x1)
    T[(g + 1) & 0x1f] = (byte) (T[(g + 1) & 0x1f] ^ x2)
    T[(g + 2) & 0x1f] = (byte) (T[(g + 2) & 0x1f] ^ x3)
    T[(g + 3) & 0x1f] = (byte) (T[(g + 3) & 0x1f] ^ x4)
    g = (byte) ((g + 4) & 0x1f)
    let temp: Int8 = P[n & 0xff]
    P[n & 0xff] = P[s & 0xff]
    P[s & 0xff] = temp
    n = (byte) ((n + 1) & 0xff)
    }

}