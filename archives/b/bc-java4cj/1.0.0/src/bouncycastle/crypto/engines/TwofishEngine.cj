// TwofishEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.TwofishEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class that {

    public func init(encrypting: Bool, params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            this.encrypting = encrypting;
            this.workingKey = ((KeyParameter)params).getKey();

            int keyBits = this.workingKey.size * 8;
            switch (keyBits)
            {
            case 128:
            case 192:
            case 256:
                break;
            default:
                throw new IllegalArgumentException("Key length not 128/192/256 bits.");
            }

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), keyBits, params, Utils.getPurpose(encrypting)));

            this.k64Cnt = this.workingKey.size / 8;
            setKey(this.workingKey) {
        ;

            return
    }
    throw new IllegalArgumentException("invalid parameter passed to Twofish init - " + params.type.getName())
    }

    public func getAlgorithmName(): String {
    return "Twofish"
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("Twofish not initialised") {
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
    if (this.workingKey != null)        {
            setKey(this.workingKey) {
    }
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func setKey(key: Array<Int8>) {
    let k32e: Array<Int64> = Array<Int64>(MAX_KEY_BITS/64)
    // 4
    let k32o: Array<Int64> = Array<Int64>(MAX_KEY_BITS/64)
    // 4
    let sBoxKeys: Array<Int64> = Array<Int64>(MAX_KEY_BITS/64)
    // 4
    gSubKeys = new int[TOTAL_SUBKEYS]
    // * k64Cnt is the number of 8 byte blocks (64 chunks) that are in the input key.
         * The input key is 16, 24 or 32 bytes, so the range for k64Cnt is 2..4
    // for (int i=0; i<k64Cnt ; i++)        {
            int p = i* 8;

            k32e[i] = Pack.littleEndianToInt(key, p);
            k32o[i] = Pack.littleEndianToInt(key, p + 4);

            sBoxKeys[k64Cnt-1-i] = RS_MDS_Encode(k32e[i], k32o[i]);
        }
    int q,A,B
    for (i in 0..TOTAL_SUBKEYS / 2) {
        q = i*SK_STEP
        A = F32(q,         k32e)
        B = F32(q+SK_BUMP, k32o)
        B = Integers.rotateLeft(B, 8)
        A += B
        gSubKeys[i*2] = A
        A += B
        gSubKeys[i*2 + 1] = A << SK_ROTL | A >>> (32-SK_ROTL)
    }
    // * fully expand the table for speed
    // int k0 = sBoxKeys[0];
    let k1: Int64 = sBoxKeys[1]
    let k2: Int64 = sBoxKeys[2]
    let k3: Int64 = sBoxKeys[3]
    int b0, b1, b2, b3
    gSBox = new int[4*MAX_KEY_BITS]
    for (i in 0..MAX_KEY_BITS) {
        b0 = b1 = b2 = b3 = i
        match (k64Cnt & 3)            {
                case 1:
                    gSBox[i*2]       = gMDS0[(P[P_01][b0] & 0xff) ^ b0(k0)];
                    gSBox[i*2+1]     = gMDS1[(P[P_11][b1] & 0xff) ^ b1(k0)];
                    gSBox[i*2+0x200] = gMDS2[(P[P_21][b2] & 0xff) ^ b2(k0)];
                    gSBox[i*2+0x201] = gMDS3[(P[P_31][b3] & 0xff) ^ b3(k0)];
                break;
                case 0: // 256 bits of key
                    b0 = (P[P_04][b0] & 0xff) ^ b0(k3);
                    b1 = (P[P_14][b1] & 0xff) ^ b1(k3);
                    b2 = (P[P_24][b2] & 0xff) ^ b2(k3);
                    b3 = (P[P_34][b3] & 0xff) ^ b3(k3);
                    // fall through, having pre-processed b[0]..b[3] with k32[3]
                case 3: // 192 bits of key
                    b0 = (P[P_03][b0] & 0xff) ^ b0(k2);
                    b1 = (P[P_13][b1] & 0xff) ^ b1(k2);
                    b2 = (P[P_23][b2] & 0xff) ^ b2(k2);
                    b3 = (P[P_33][b3] & 0xff) ^ b3(k2);
                    // fall through, having pre-processed b[0]..b[3] with k32[2]
                case 2: // 128 bits of key
                    gSBox[i*2]   = gMDS0[(P[P_01]
                        [(P[P_02][b0] & 0xff) ^ b0(k1)] & 0xff) ^ b0(k0)];
                    gSBox[i*2+1] = gMDS1[(P[P_11]
                        [(P[P_12][b1] & 0xff) ^ b1(k1)] & 0xff) ^ b1(k0)];
                    gSBox[i*2+0x200] = gMDS2[(P[P_21]
                        [(P[P_22][b2] & 0xff) ^ b2(k1)] & 0xff) ^ b2(k0)];
                    gSBox[i*2+0x201] = gMDS3[(P[P_31]
                        [(P[P_32][b3] & 0xff) ^ b3(k1)] & 0xff) ^ b3(k0) {
        }
    }
    // * the function exits having setup the gSBox with the 
         * input key material.
    // 
    }

    public func encryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64) {
    let x0: Int64 = Pack.littleEndianToInt(src, srcIndex) ^ gSubKeys[INPUT_WHITEN]
    let x1: Int64 = Pack.littleEndianToInt(src, srcIndex + 4) ^ gSubKeys[INPUT_WHITEN + 1]
    let x2: Int64 = Pack.littleEndianToInt(src, srcIndex + 8) ^ gSubKeys[INPUT_WHITEN + 2]
    let x3: Int64 = Pack.littleEndianToInt(src, srcIndex + 12) ^ gSubKeys[INPUT_WHITEN + 3]
    let k: Int64 = ROUND_SUBKEYS
    int t0, t1
    for (r in 0..ROUNDS) {
        t0 = Fe32_0(x0)
        t1 = Fe32_3(x1)
        x2 ^= t0 + t1 + gSubKeys[k++]
        x2 = Integers.rotateRight(x2, 1)
        x3 = Integers.rotateLeft(x3, 1) ^ (t0 + 2*t1 + gSubKeys[k++])
        t0 = Fe32_0(x2)
        t1 = Fe32_3(x3)
        x0 ^= t0 + t1 + gSubKeys[k++]
        x0 = Integers.rotateRight(x0, 1)
        x1 = Integers.rotateLeft(x1, 1) ^ (t0 + 2*t1 + gSubKeys[k++])
    }
    Pack.intToLittleEndian(x2 ^ gSubKeys[OUTPUT_WHITEN], dst, dstIndex)
    Pack.intToLittleEndian(x3 ^ gSubKeys[OUTPUT_WHITEN + 1], dst, dstIndex + 4)
    Pack.intToLittleEndian(x0 ^ gSubKeys[OUTPUT_WHITEN + 2], dst, dstIndex + 8)
    Pack.intToLittleEndian(x1 ^ gSubKeys[OUTPUT_WHITEN + 3], dst, dstIndex + 12)
    }

    public func decryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64) {
    let x2: Int64 = Pack.littleEndianToInt(src, srcIndex) ^ gSubKeys[OUTPUT_WHITEN]
    let x3: Int64 = Pack.littleEndianToInt(src, srcIndex + 4) ^ gSubKeys[OUTPUT_WHITEN + 1]
    let x0: Int64 = Pack.littleEndianToInt(src, srcIndex + 8) ^ gSubKeys[OUTPUT_WHITEN + 2]
    let x1: Int64 = Pack.littleEndianToInt(src, srcIndex + 12) ^ gSubKeys[OUTPUT_WHITEN + 3]
    let k: Int64 = ROUND_SUBKEYS + 2 * ROUNDS -1
    int t0, t1
    for (r in 0..ROUNDS) {
        t0 = Fe32_0(x2)
        t1 = Fe32_3(x3)
        x1 ^= t0 + 2*t1 + gSubKeys[k--]
        x0 = Integers.rotateLeft(x0, 1) ^ (t0 + t1 + gSubKeys[k--])
        x1 = Integers.rotateRight(x1, 1)
        t0 = Fe32_0(x0)
        t1 = Fe32_3(x1)
        x3 ^= t0 + 2*t1 + gSubKeys[k--]
        x2 = Integers.rotateLeft(x2, 1) ^ (t0 + t1 + gSubKeys[k--])
        x3 = Integers.rotateRight(x3, 1)
    }
    Pack.intToLittleEndian(x0 ^ gSubKeys[INPUT_WHITEN], dst, dstIndex)
    Pack.intToLittleEndian(x1 ^ gSubKeys[INPUT_WHITEN + 1], dst, dstIndex + 4)
    Pack.intToLittleEndian(x2 ^ gSubKeys[INPUT_WHITEN + 2], dst, dstIndex + 8)
    Pack.intToLittleEndian(x3 ^ gSubKeys[INPUT_WHITEN + 3], dst, dstIndex + 12)
    }

    public func F32(x: Int64, k32: Array<Int64>): Int64 {
    let b0: Int64 = b0(x)
    let b1: Int64 = b1(x)
    let b2: Int64 = b2(x)
    let b3: Int64 = b3(x)
    let k0: Int64 = k32[0]
    let k1: Int64 = k32[1]
    let k2: Int64 = k32[2]
    let k3: Int64 = k32[3]
    let result: Int64 = 0
    match (k64Cnt & 3)        {
            case 1:
                result = gMDS0[(P[P_01][b0] & 0xff) ^ b0(k0)] ^
                         gMDS1[(P[P_11][b1] & 0xff) ^ b1(k0)] ^
                         gMDS2[(P[P_21][b2] & 0xff) ^ b2(k0)] ^
                         gMDS3[(P[P_31][b3] & 0xff) ^ b3(k0)];
                break;
            case 0: /* 256 bits of key */
                b0 = (P[P_04][b0] & 0xff) ^ b0(k3);
                b1 = (P[P_14][b1] & 0xff) ^ b1(k3);
                b2 = (P[P_24][b2] & 0xff) ^ b2(k3);
                b3 = (P[P_34][b3] & 0xff) ^ b3(k3);
            case 3: 
                b0 = (P[P_03][b0] & 0xff) ^ b0(k2);
                b1 = (P[P_13][b1] & 0xff) ^ b1(k2);
                b2 = (P[P_23][b2] & 0xff) ^ b2(k2);
                b3 = (P[P_33][b3] & 0xff) ^ b3(k2);
            case 2:
                result = 
                gMDS0[(P[P_01][(P[P_02][b0]&0xff)^b0(k1)]&0xff)^b0(k0)] ^ 
                gMDS1[(P[P_11][(P[P_12][b1]&0xff)^b1(k1)]&0xff)^b1(k0)] ^
                gMDS2[(P[P_21][(P[P_22][b2]&0xff)^b2(k1)]&0xff)^b2(k0)] ^
                gMDS3[(P[P_31][(P[P_32][b3]&0xff)^b3(k1)]&0xff)^b3(k0) {
    }
    return result
    }

    public func RS_MDS_Encode(k0: Int64, k1: Int64): Int64 {
    let r: Int64 = k1
    for (i in 0..4) {
        // shift 1 byte at a time        {
            r = RS_rem(r);
    }
    r ^= k0
    for (i in 0..4) {
        r = RS_rem(r)
    }
    return r
    }

    public func RS_rem(x: Int64): Int64 {
    let b: Int64 = (x >>> 24) & 0xff
    let g2: Int64 = (if(((b << 1) ^                  ((b & 0x80) != 0) { RS_GF_FDBK } else { 0)) & 0xff })
    let g3: Int64 = (if(((b >>> 1) ^                  ((b & 0x01) != 0) { (RS_GF_FDBK >>> 1) } else { 0)) ^ g2 })
    return ((x << 8) ^ (g3 << 24) ^ (g2 << 16) ^ (g3 << 8) ^ b)
    }

    public func LFSR1(x: Int64): Int64 {
    return (if((x >> 1) ^                 (((x & 0x01) != 0)) { GF256_FDBK_2 } else { 0) })
    }

    public func LFSR2(x: Int64): Int64 {
    return (if((x >> 2) ^                (((x & 0x02) != 0)) { GF256_FDBK_2 } else { (if(0) ^                (((x & 0x01) != 0)) { GF256_FDBK_4 } else { 0) }) })
    }

    public func Mx_X(x: Int64): Int64 {
    return x ^ LFSR2(x)
    }

    public func Mx_Y(x: Int64): Int64 {
    return x ^ LFSR1(x) ^ LFSR2(x)
    }

    public func b0(x: Int64): Int64 {
    return x & 0xff
    }

    public func b1(x: Int64): Int64 {
    return (x >>> 8) & 0xff
    }

    public func b2(x: Int64): Int64 {
    return (x >>> 16) & 0xff
    }

    public func b3(x: Int64): Int64 {
    return (x >>> 24) & 0xff
    }

    public func Fe32_0(x: Int64): Int64 {
    return gSBox[ 0x000 + 2*(x & 0xff) ] ^               gSBox[ 0x001 + 2*((x >>> 8) & 0xff) ] ^               gSBox[ 0x200 + 2*((x >>> 16) & 0xff) ] ^               gSBox[ 0x201 + 2*((x >>> 24) & 0xff) ]
    }

    public func Fe32_3(x: Int64): Int64 {
    return gSBox[ 0x000 + 2*((x >>> 24) & 0xff) ] ^               gSBox[ 0x001 + 2*(x & 0xff) ] ^               gSBox[ 0x200 + 2*((x >>> 8) & 0xff) ] ^               gSBox[ 0x201 + 2*((x >>> 16) & 0xff) ]
    }

}