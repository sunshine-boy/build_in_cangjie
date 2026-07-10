// BlowfishEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.BlowfishEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter

class that {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            this.encrypting = encrypting;
            this.workingKey = ((KeyParameter)params).getKey();
            setKey(this.workingKey);

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), bitsOfSecurity(), params, getPurpose())) {
        ;
            return
    }
    throw new IllegalArgumentException("invalid parameter passed to Blowfish init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "Blowfish"
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("Blowfish not initialised") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (encrypting)        {
            encryptBlock(in, inOff, out, outOff) {
    }
    else        {    
            decryptBlock(in, inOff, out, outOff);
        }
    return BLOCK_SIZE
    }

    public func reset() {
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func F(x: Int64): Int64 {
    return (((S0[(x >>> 24)] + S1[(x >>> 16) & 0xff])                            ^ S2[(x >>> 8) & 0xff]) + S3[x & 0xff])
    }

    public func processTable(xl: Int64, xr: Int64, table: Array<Int64>) {
    let size: Int64 = table.size
    for (s in 0..size) {
        xl ^= P[0]
        for (i in 0..ROUNDS) {
            xr ^= F(xl) ^ P[i]
            xl ^= F(xr) ^ P[i + 1]
        }
        xr ^= P[ROUNDS + 1]
        // suppress LGTM warnings index-out-of-bounds since the loop increments s by 2
        ements s by 2            table[s] = xr
        table[s + 1] = xl
        // lgtm [java/index-out-of-bounds]
        xr = xl
        // end of cycle swap
        xl = table[s]
    }
    }

    public func setKey(key: Array<Int8>) {
    if (key.size < 4 || key.size > 56)        {
            throw new IllegalArgumentException("key length must be in range 32 to 448 bits") {
    }
    // * - comments are from _Applied Crypto_, Schneier, p338
         * please be careful comparing the two, AC numbers the
         * arrays from 1, the enclosed code from 0.
         *
         * (1)
         * Initialise the S-boxes and the P-array, with a fixed string
         * This string contains the hexadecimal digits of pi (3.141...)
    // System.arraycopy(KS0, 0, S0, 0, SBOX_SK);
    Array::copyOf(KS1,  SBOX_SK)
    Array::copyOf(KS2,  SBOX_SK)
    Array::copyOf(KS3,  SBOX_SK)
    Array::copyOf(KP,  P_SZ)
    // * (2)
         * Now, XOR P[0] with the first 32 bits of the key, XOR P[1] with the
         * second 32-bits of the key, and so on for all bits of the key
         * (up to P[17]).  Repeatedly cycle through the key bits until the
         * entire P-array has been XOR-ed with the key bits
    // int keyLength = key.length;
    let keyIndex: Int64 = 0
    for (i in 0..P_SZ) {
        // get the 32 bits of the key, in 4 * 8 bit chunks
        let data: Int64 = 0x0000000
        for (j in 0..4) {
            // create a 32 bit block
            data = (data << 8) | (key[keyIndex++] & 0xff)
            // wrap when we get to the end of the key
            he end of the key                if (keyIndex >= keyLength)                {
                    keyIndex = 0;
                }
        }
        // XOR the newly created 32 bit chunk onto the P-array
        the P-array            P[i] ^= data
    }
    // * (3)
         * Encrypt the all-zero string with the Blowfish algorithm, using
         * the subkeys described in (1) and (2)
         *
         * (4)
         * Replace P1 and P2 with the output of step (3)
         *
         * (5)
         * Encrypt the output of step(3) using the Blowfish algorithm,
         * with the modified subkeys.
         *
         * (6)
         * Replace P3 and P4 with the output of step (5)
         *
         * (7)
         * Continue the process, replacing all elements of the P-array
         * and then all four S-boxes in order, with the output of the
         * continuously changing Blowfish algorithm
    // processTable(0, 0, P);
    processTable(P[P_SZ - 2], P[P_SZ - 1], S0)
    processTable(S0[SBOX_SK - 2], S0[SBOX_SK - 1], S1)
    processTable(S1[SBOX_SK - 2], S1[SBOX_SK - 1], S2)
    processTable(S2[SBOX_SK - 2], S2[SBOX_SK - 1], S3)
    }

    public func encryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64) {
    let xl: Int64 = BytesTo32bits(src, srcIndex)
    let xr: Int64 = BytesTo32bits(src, srcIndex+4)
    xl ^= P[0]
    for (i in 0..ROUNDS) {
        xr ^= F(xl) ^ P[i]
        xl ^= F(xr) ^ P[i + 1]
    }
    xr ^= P[ROUNDS + 1]
    Bits32ToBytes(xr, dst, dstIndex)
    Bits32ToBytes(xl, dst, dstIndex + 4)
    }

    public func decryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64) {
    let xl: Int64 = BytesTo32bits(src, srcIndex)
    let xr: Int64 = BytesTo32bits(src, srcIndex + 4)
    xl ^= P[ROUNDS + 1]
    var i = ROUNDS
    while (i > 0) {
        xr ^= F(xl) ^ P[i]
        xl ^= F(xr) ^ P[i - 1]
        i -= 2
    }
    xr ^= P[0]
    Bits32ToBytes(xr, dst, dstIndex)
    Bits32ToBytes(xl, dst, dstIndex+4)
    }

    public func BytesTo32bits(b: Array<Int8>, i: Int64): Int64 {
    return ((b[i]   & 0xff) << 24) |              ((b[i+1] & 0xff) << 16) |             ((b[i+2] & 0xff) << 8) |             ((b[i+3] & 0xff))
    }

    public func Bits32ToBytes(in: Int64, b: Array<Int8>, offset: Int64) {
    b[offset + 3] = (byte)in
    b[offset + 2] = (byte)(in >> 8)
    b[offset + 1] = (byte)(in >> 16)
    b[offset]     = (byte)(in >> 24)
    }

    public func bitsOfSecurity(): Int64 {
    if (workingKey == null) {
        return 256
    }
    return (if((workingKey.size > 32)) { 256 } else { workingKey.size * 8 })
    }

    public func getPurpose(): CryptoServicePurpose {
    if (workingKey == null) {
        return CryptoServicePurpose.ANY
    }
    return (if(encrypting) { CryptoServicePurpose.ENCRYPTION } else { CryptoServicePurpose.DECRYPTION })
    }

}