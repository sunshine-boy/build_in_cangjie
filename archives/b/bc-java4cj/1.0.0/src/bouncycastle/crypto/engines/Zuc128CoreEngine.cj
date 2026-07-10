// Zuc128CoreEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Zuc128CoreEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Memoable

class Zuc128CoreEngine {

    public func init(forEncryption: final boolean, params: final CipherParameters) {
    // * encryption and decryption is completely symmetrical.
    // Determine parameters
    // ameters */        CipherParameters myParams = params;
    var newKey: Array<Int8>? = null
    var newIV: Array<Int8>? = null
    if ((myParams instanceof ParametersWithIV))        {
            final ParametersWithIV ivParams = (ParametersWithIV)myParams;
            newIV = ivParams.getIV();
            myParams = ivParams.getParameters() {
    }
    if (myParams instanceof KeyParameter)        {
            final KeyParameter keyParam = (KeyParameter)myParams;
            newKey = keyParam.getKey() {
    }
    // Initialise engine and mark as initialised
    ialised */        theIndex = 0
    theIterations = 0
    setKeyAndIV(newKey, newIV)
    (if(CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), newKey.size * 8,            params, forEncryption) { CryptoServicePurpose.ENCRYPTION } else { CryptoServicePurpose.DECRYPTION)) })
    // Save reset state
    t state */        theResetState = (Zuc128CoreEngine)copy()
    }

    public func getMaxIterations(): Int64 {
    return 2047
    }

    public func getAlgorithmName(): String {
    return "Zuc-128"
    }

    public func processBytes(in: Array<final byte>, inOff: final int, len: final int, out: Array<final byte>, outOff: final int): Int64 {
    // Check for errors
    errors */        if (theResetState == null)        {
            throw new IllegalStateException(getAlgorithmName() + " not initialised");
        }
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    // Loop through the input bytes
    t bytes */        for (int i = 0; i < len; i++)        {
            out[i + outOff] = returnByte(in[i + inOff]);
        }
    return len
    }

    public func reset() {
    if (theResetState != null)        {
            reset(theResetState) {
    }
    }

    public func returnByte(in: final byte): Int8 {
    // Make the keyStream if required
    quired */        if (theIndex == 0)        {
            makeKeyStream();
        }
    // Map the next byte and adjust index
    t index */        final byte out = (byte)(keyStream[theIndex] ^ in)
    theIndex = (theIndex + 1) % 4
    // Integer.BYTES
    // Return the mapped character
    aracter */        return out
    }

    static public func encode32be(val: Int64, buf: Array<Int8>, off: Int64) {
    buf[off] = (byte)(val >> 24)
    buf[off + 1] = (byte)(val >> 16)
    buf[off + 2] = (byte)(val >> 8)
    buf[off + 3] = (byte)val
    }

    public func AddM(a: final int, b: final int): Int64 {
    final int c = a + b
    return (c & 0x7FFFFFFF) + (c >>> 31)
    }

    static public func MulByPow2(x: final int, k: final int): Int64 {
    return ((((x) << k) | ((x) >>> (31 - k))) & 0x7FFFFFFF)
    }

    public func LFSRWithInitialisationMode(u: final int) {
    let f: Int64 = LFSR[0]
    let v: Int64 = MulByPow2(LFSR[0], 8)
    f = AddM(f, v)
    v = MulByPow2(LFSR[4], 20)
    f = AddM(f, v)
    v = MulByPow2(LFSR[10], 21)
    f = AddM(f, v)
    v = MulByPow2(LFSR[13], 17)
    f = AddM(f, v)
    v = MulByPow2(LFSR[15], 15)
    f = AddM(f, v)
    f = AddM(f, u)
    // update the state
    e state */        LFSR[0] = LFSR[1]
    LFSR[1] = LFSR[2]
    LFSR[2] = LFSR[3]
    LFSR[3] = LFSR[4]
    LFSR[4] = LFSR[5]
    LFSR[5] = LFSR[6]
    LFSR[6] = LFSR[7]
    LFSR[7] = LFSR[8]
    LFSR[8] = LFSR[9]
    LFSR[9] = LFSR[10]
    LFSR[10] = LFSR[11]
    LFSR[11] = LFSR[12]
    LFSR[12] = LFSR[13]
    LFSR[13] = LFSR[14]
    LFSR[14] = LFSR[15]
    LFSR[15] = f
    }

    public func LFSRWithWorkMode() {
    int f, v
    f = LFSR[0]
    v = MulByPow2(LFSR[0], 8)
    f = AddM(f, v)
    v = MulByPow2(LFSR[4], 20)
    f = AddM(f, v)
    v = MulByPow2(LFSR[10], 21)
    f = AddM(f, v)
    v = MulByPow2(LFSR[13], 17)
    f = AddM(f, v)
    v = MulByPow2(LFSR[15], 15)
    f = AddM(f, v)
    // update the state
    e state */        LFSR[0] = LFSR[1]
    LFSR[1] = LFSR[2]
    LFSR[2] = LFSR[3]
    LFSR[3] = LFSR[4]
    LFSR[4] = LFSR[5]
    LFSR[5] = LFSR[6]
    LFSR[6] = LFSR[7]
    LFSR[7] = LFSR[8]
    LFSR[8] = LFSR[9]
    LFSR[9] = LFSR[10]
    LFSR[10] = LFSR[11]
    LFSR[11] = LFSR[12]
    LFSR[12] = LFSR[13]
    LFSR[13] = LFSR[14]
    LFSR[14] = LFSR[15]
    LFSR[15] = f
    }

    public func BitReorganization() {
    BRC[0] = ((LFSR[15] & 0x7FFF8000) << 1) | (LFSR[14] & 0xFFFF)
    BRC[1] = ((LFSR[11] & 0xFFFF) << 16) | (LFSR[9] >>> 15)
    BRC[2] = ((LFSR[7] & 0xFFFF) << 16) | (LFSR[5] >>> 15)
    BRC[3] = ((LFSR[2] & 0xFFFF) << 16) | (LFSR[0] >>> 15)
    }

    static public func L1(X: final int): Int64 {
    return (X ^ ROT(X, 2) ^ ROT(X, 10) ^ ROT(X, 18) ^ ROT(X, 24))
    }

    static public func L2(X: final int): Int64 {
    return (X ^ ROT(X, 8) ^ ROT(X, 14) ^ ROT(X, 22) ^ ROT(X, 30))
    }

    static public func MAKEU32(a: final byte, b: final byte, c: final byte, d: final byte): Int64 {
    return (((a & 0xFF) << 24) | ((b & 0xFF) << 16) | ((c & 0xFF) << 8) | ((d & 0xFF)))
    }

    static public func MAKEU31(a: final byte, b: final short, c: final byte): Int64 {
    return (((a & 0xFF) << 23) | ((b & 0xFFFF) << 8) | (c & 0xFF))
    }

    public func setKeyAndIV(pLFSR: Array<final int>, k: Array<final byte>, iv: Array<final byte>) {
    // Check lengths
    engths */        if (k == null || k.size != 16)        {
            throw new IllegalArgumentException("A key of 16 bytes is needed");
        }
    if (iv == null || iv.size != 16)        {
            throw new IllegalArgumentException("An IV of 16 bytes is needed") {
    }
    // expand key
    and key */        LFSR[0] = MAKEU31(k[0], EK_d[0], iv[0])
    LFSR[1] = MAKEU31(k[1], EK_d[1], iv[1])
    LFSR[2] = MAKEU31(k[2], EK_d[2], iv[2])
    LFSR[3] = MAKEU31(k[3], EK_d[3], iv[3])
    LFSR[4] = MAKEU31(k[4], EK_d[4], iv[4])
    LFSR[5] = MAKEU31(k[5], EK_d[5], iv[5])
    LFSR[6] = MAKEU31(k[6], EK_d[6], iv[6])
    LFSR[7] = MAKEU31(k[7], EK_d[7], iv[7])
    LFSR[8] = MAKEU31(k[8], EK_d[8], iv[8])
    LFSR[9] = MAKEU31(k[9], EK_d[9], iv[9])
    LFSR[10] = MAKEU31(k[10], EK_d[10], iv[10])
    LFSR[11] = MAKEU31(k[11], EK_d[11], iv[11])
    LFSR[12] = MAKEU31(k[12], EK_d[12], iv[12])
    LFSR[13] = MAKEU31(k[13], EK_d[13], iv[13])
    LFSR[14] = MAKEU31(k[14], EK_d[14], iv[14])
    LFSR[15] = MAKEU31(k[15], EK_d[15], iv[15])
    }

    public func makeKeyStream() {
    encode32be(makeKeyStreamWord(), keyStream, 0)
    }

    public func makeKeyStreamWord(): Int64 {
    if (theIterations++ >= getMaxIterations())        {
            throw new IllegalStateException("Too much data processed by singleKey/IV") {
    }
    BitReorganization()
    final int result = F() ^ BRC[3]
    LFSRWithWorkMode()
    return result
    }

    public func copy(): Memoable {
    return Zuc128CoreEngine(this)
    }

}