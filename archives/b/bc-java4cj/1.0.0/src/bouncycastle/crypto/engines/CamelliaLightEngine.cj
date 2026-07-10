// CamelliaLightEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.CamelliaLightEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Bytes

class CamelliaLightEngine {

    static public func rightRotate(x: Int64, s: Int64): Int64 {
    return (((x) >>> (s)) + ((x) << (32 - s)))
    }

    static public func leftRotate(x: Int64, s: Int64): Int64 {
    return ((x) << (s)) + ((x) >>> (32 - s))
    }

    static public func roldq(rot: Int64, ki: Array<Int64>, ioff: Int64, ko: Array<Int64>, ooff: Int64) {
    ko[0 + ooff] = (ki[0 + ioff] << rot) | (ki[1 + ioff] >>> (32 - rot))
    ko[1 + ooff] = (ki[1 + ioff] << rot) | (ki[2 + ioff] >>> (32 - rot))
    ko[2 + ooff] = (ki[2 + ioff] << rot) | (ki[3 + ioff] >>> (32 - rot))
    ko[3 + ooff] = (ki[3 + ioff] << rot) | (ki[0 + ioff] >>> (32 - rot))
    ki[0 + ioff] = ko[0 + ooff]
    ki[1 + ioff] = ko[1 + ooff]
    ki[2 + ioff] = ko[2 + ooff]
    ki[3 + ioff] = ko[3 + ooff]
    }

    static public func decroldq(rot: Int64, ki: Array<Int64>, ioff: Int64, ko: Array<Int64>, ooff: Int64) {
    ko[2 + ooff] = (ki[0 + ioff] << rot) | (ki[1 + ioff] >>> (32 - rot))
    ko[3 + ooff] = (ki[1 + ioff] << rot) | (ki[2 + ioff] >>> (32 - rot))
    ko[0 + ooff] = (ki[2 + ioff] << rot) | (ki[3 + ioff] >>> (32 - rot))
    ko[1 + ooff] = (ki[3 + ioff] << rot) | (ki[0 + ioff] >>> (32 - rot))
    ki[0 + ioff] = ko[2 + ooff]
    ki[1 + ioff] = ko[3 + ooff]
    ki[2 + ioff] = ko[0 + ooff]
    ki[3 + ioff] = ko[1 + ooff]
    }

    static public func roldqo32(rot: Int64, ki: Array<Int64>, ioff: Int64, ko: Array<Int64>, ooff: Int64) {
    ko[0 + ooff] = (ki[1 + ioff] << (rot - 32)) | (ki[2 + ioff] >>> (64 - rot))
    ko[1 + ooff] = (ki[2 + ioff] << (rot - 32)) | (ki[3 + ioff] >>> (64 - rot))
    ko[2 + ooff] = (ki[3 + ioff] << (rot - 32)) | (ki[0 + ioff] >>> (64 - rot))
    ko[3 + ooff] = (ki[0 + ioff] << (rot - 32)) | (ki[1 + ioff] >>> (64 - rot))
    ki[0 + ioff] = ko[0 + ooff]
    ki[1 + ioff] = ko[1 + ooff]
    ki[2 + ioff] = ko[2 + ooff]
    ki[3 + ioff] = ko[3 + ooff]
    }

    static public func decroldqo32(rot: Int64, ki: Array<Int64>, ioff: Int64, ko: Array<Int64>, ooff: Int64) {
    ko[2 + ooff] = (ki[1 + ioff] << (rot - 32)) | (ki[2 + ioff] >>> (64 - rot))
    ko[3 + ooff] = (ki[2 + ioff] << (rot - 32)) | (ki[3 + ioff] >>> (64 - rot))
    ko[0 + ooff] = (ki[3 + ioff] << (rot - 32)) | (ki[0 + ioff] >>> (64 - rot))
    ko[1 + ooff] = (ki[0 + ioff] << (rot - 32)) | (ki[1 + ioff] >>> (64 - rot))
    ki[0 + ioff] = ko[2 + ooff]
    ki[1 + ioff] = ko[3 + ooff]
    ki[2 + ioff] = ko[0 + ooff]
    ki[3 + ioff] = ko[1 + ooff]
    }

    public func bytes2int(src: Array<Int8>, offset: Int64): Int64 {
    let word: Int64 = 0
    for (i in 0..4) {
        word = (word << 8) + (src[i + offset] & MASK8)
    }
    return word
    }

    public func int2bytes(word: Int64, dst: Array<Int8>, offset: Int64) {
    for (i in 0..4) {
        dst[(3 - i) + offset] = (byte)word
        word >>>= 8
    }
    }

    public func sbox2(x: Int64): Int64 {
    return (Bytes.rotateLeft(SBOX1[x], 1) & MASK8)
    }

    public func sbox3(x: Int64): Int64 {
    return (Bytes.rotateLeft(SBOX1[x], 7) & MASK8)
    }

    public func sbox4(x: Int64): Int64 {
    return (SBOX1[((int)Bytes.rotateLeft((byte)x, 1) & MASK8)] & MASK8)
    }

    public func camelliaF2(s: Array<Int64>, skey: Array<Int64>, keyoff: Int64) {
    int t1, t2, u, v
    t1 = s[0] ^ skey[0 + keyoff]
    u = sbox4((t1 & MASK8))
    u |= (sbox3(((t1 >>> 8) & MASK8)) << 8)
    u |= (sbox2(((t1 >>> 16) & MASK8)) << 16)
    u |= ((int)(SBOX1[((t1 >>> 24) & MASK8)] & MASK8) << 24)
    t2 = s[1] ^ skey[1 + keyoff]
    v = (int)SBOX1[(t2 & MASK8)] & MASK8
    v |= (sbox4(((t2 >>> 8) & MASK8)) << 8)
    v |= (sbox3(((t2 >>> 16) & MASK8)) << 16)
    v |= (sbox2(((t2 >>> 24) & MASK8)) << 24)
    v = leftRotate(v, 8)
    u ^= v
    v = leftRotate(v, 8) ^ u
    u = rightRotate(u, 8) ^ v
    s[2] ^= leftRotate(v, 16) ^ u
    s[3] ^= leftRotate(u, 8)
    t1 = s[2] ^ skey[2 + keyoff]
    u = sbox4((t1 & MASK8))
    u |= sbox3(((t1 >>> 8) & MASK8)) << 8
    u |= sbox2(((t1 >>> 16) & MASK8)) << 16
    u |= ((int)SBOX1[((t1 >>> 24) & MASK8)] & MASK8) << 24
    t2 = s[3] ^ skey[3 + keyoff]
    v = ((int)SBOX1[(t2 & MASK8)] & MASK8)
    v |= sbox4(((t2 >>> 8) & MASK8)) << 8
    v |= sbox3(((t2 >>> 16) & MASK8)) << 16
    v |= sbox2(((t2 >>> 24) & MASK8)) << 24
    v = leftRotate(v, 8)
    u ^= v
    v = leftRotate(v, 8) ^ u
    u = rightRotate(u, 8) ^ v
    s[0] ^= leftRotate(v, 16) ^ u
    s[1] ^= leftRotate(u, 8)
    }

    public func camelliaFLs(s: Array<Int64>, fkey: Array<Int64>, keyoff: Int64) {
    s[1] ^= leftRotate(s[0] & fkey[0 + keyoff], 1)
    s[0] ^= fkey[1 + keyoff] | s[1]
    s[2] ^= fkey[3 + keyoff] | s[3]
    s[3] ^= leftRotate(fkey[2 + keyoff] & s[2], 1)
    }

    public func setKey(forEncryption: Bool, key: Array<Int8>) {
    this.forEncryption = forEncryption
    let k: Array<Int64> = Array<Int64>(8)
    let ka: Array<Int64> = Array<Int64>(4)
    let kb: Array<Int64> = Array<Int64>(4)
    let t: Array<Int64> = Array<Int64>(4)
    _keySize = key.size
    match (key.size)        {
        case 16:
            k[0] = bytes2int(key, 0);
            k[1] = bytes2int(key, 4);
            k[2] = bytes2int(key, 8);
            k[3] = bytes2int(key, 12);
            k[4] = k[5] = k[6] = k[7] = 0;
            break;
        case 24:
            k[0] = bytes2int(key, 0);
            k[1] = bytes2int(key, 4);
            k[2] = bytes2int(key, 8);
            k[3] = bytes2int(key, 12);
            k[4] = bytes2int(key, 16);
            k[5] = bytes2int(key, 20);
            k[6] = ~k[4];
            k[7] = ~k[5];
            break;
        case 32:
            k[0] = bytes2int(key, 0);
            k[1] = bytes2int(key, 4);
            k[2] = bytes2int(key, 8);
            k[3] = bytes2int(key, 12);
            k[4] = bytes2int(key, 16);
            k[5] = bytes2int(key, 20);
            k[6] = bytes2int(key, 24);
            k[7] = bytes2int(key, 28);
            break;
        default:
            throw new
                IllegalArgumentException("key sizes are only 16/24/32 bytes.") {
    }
    for (i in 0..4) {
        ka[i] = k[i] ^ k[i + 4]
    }
    // compute KA
    ute KA */        camelliaF2(ka, SIGMA, 0)
    for (i in 0..4) {
        ka[i] ^= k[i]
    }
    camelliaF2(ka, SIGMA, 4)
    if (_keySize == 16)        {
            if (forEncryption)
            {
                /* KL dependant keys */
                kw[0] = k[0];
                kw[1] = k[1];
                kw[2] = k[2];
                kw[3] = k[3];
                roldq(15, k, 0, subkey, 4);
                roldq(30, k, 0, subkey, 12);
                roldq(15, k, 0, t, 0);
                subkey[18] = t[2];
                subkey[19] = t[3];
                roldq(17, k, 0, ke, 4);
                roldq(17, k, 0, subkey, 24);
                roldq(17, k, 0, subkey, 32);
                /* KA dependant keys */
                subkey[0] = ka[0];
                subkey[1] = ka[1];
                subkey[2] = ka[2];
                subkey[3] = ka[3];
                roldq(15, ka, 0, subkey, 8);
                roldq(15, ka, 0, ke, 0);
                roldq(15, ka, 0, t, 0);
                subkey[16] = t[0];
                subkey[17] = t[1];
                roldq(15, ka, 0, subkey, 20);
                roldqo32(34, ka, 0, subkey, 28);
                roldq(17, ka, 0, kw, 4);

            }
            else
            { // decryption
                /* KL dependant keys */
                kw[4] = k[0];
                kw[5] = k[1];
                kw[6] = k[2];
                kw[7] = k[3];
                decroldq(15, k, 0, subkey, 28);
                decroldq(30, k, 0, subkey, 20);
                decroldq(15, k, 0, t, 0);
                subkey[16] = t[0];
                subkey[17] = t[1];
                decroldq(17, k, 0, ke, 0);
                decroldq(17, k, 0, subkey, 8);
                decroldq(17, k, 0, subkey, 0);
                /* KA dependant keys */
                subkey[34] = ka[0];
                subkey[35] = ka[1];
                subkey[32] = ka[2];
                subkey[33] = ka[3];
                decroldq(15, ka, 0, subkey, 24);
                decroldq(15, ka, 0, ke, 4);
                decroldq(15, ka, 0, t, 0);
                subkey[18] = t[2];
                subkey[19] = t[3];
                decroldq(15, ka, 0, subkey, 12);
                decroldqo32(34, ka, 0, subkey, 4);
                roldq(17, ka, 0, kw, 0) {
        ;
            }
    }
    else        { // 192bit or 256bit
            /* compute KB */
            for (int i = 0; i < 4; i++)
            {
                kb[i] = ka[i] ^ k[i + 4];
            }
            camelliaF2(kb, SIGMA, 8);

            if (forEncryption)
            {
                /* KL dependant keys */
                kw[0] = k[0];
                kw[1] = k[1];
                kw[2] = k[2];
                kw[3] = k[3];
                roldqo32(45, k, 0, subkey, 16);
                roldq(15, k, 0, ke, 4);
                roldq(17, k, 0, subkey, 32);
                roldqo32(34, k, 0, subkey, 44);
                /* KR dependant keys */
                roldq(15, k, 4, subkey, 4);
                roldq(15, k, 4, ke, 0);
                roldq(30, k, 4, subkey, 24);
                roldqo32(34, k, 4, subkey, 36);
                /* KA dependant keys */
                roldq(15, ka, 0, subkey, 8);
                roldq(30, ka, 0, subkey, 20);
                /* 32bit rotation */
                ke[8] = ka[1];
                ke[9] = ka[2];
                ke[10] = ka[3];
                ke[11] = ka[0];
                roldqo32(49, ka, 0, subkey, 40);

                /* KB dependant keys */
                subkey[0] = kb[0];
                subkey[1] = kb[1];
                subkey[2] = kb[2];
                subkey[3] = kb[3];
                roldq(30, kb, 0, subkey, 12);
                roldq(30, kb, 0, subkey, 28);
                roldqo32(51, kb, 0, kw, 4);

            }
            else
            { // decryption
                /* KL dependant keys */
                kw[4] = k[0];
                kw[5] = k[1];
                kw[6] = k[2];
                kw[7] = k[3];
                decroldqo32(45, k, 0, subkey, 28);
                decroldq(15, k, 0, ke, 4);
                decroldq(17, k, 0, subkey, 12);
                decroldqo32(34, k, 0, subkey, 0);
                /* KR dependant keys */
                decroldq(15, k, 4, subkey, 40);
                decroldq(15, k, 4, ke, 8);
                decroldq(30, k, 4, subkey, 20);
                decroldqo32(34, k, 4, subkey, 8);
                /* KA dependant keys */
                decroldq(15, ka, 0, subkey, 36);
                decroldq(30, ka, 0, subkey, 24);
                /* 32bit rotation */
                ke[2] = ka[1];
                ke[3] = ka[2];
                ke[0] = ka[3];
                ke[1] = ka[0];
                decroldqo32(49, ka, 0, subkey, 4);

                /* KB dependant keys */
                subkey[46] = kb[0];
                subkey[47] = kb[1];
                subkey[44] = kb[2];
                subkey[45] = kb[3];
                decroldq(30, kb, 0, subkey, 32);
                decroldq(30, kb, 0, subkey, 16);
                roldqo32(51, kb, 0, kw, 0);
            }
        }
    }

    public func processBlock128(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let state: Array<Int64> = Array<Int64>(4)
    for (i in 0..4) {
        state[i] = bytes2int(in, inOff + (i * 4)) ^ kw[i]
    }
    camelliaF2(state, subkey, 0)
    camelliaF2(state, subkey, 4)
    camelliaF2(state, subkey, 8)
    camelliaFLs(state, ke, 0)
    camelliaF2(state, subkey, 12)
    camelliaF2(state, subkey, 16)
    camelliaF2(state, subkey, 20)
    camelliaFLs(state, ke, 4)
    camelliaF2(state, subkey, 24)
    camelliaF2(state, subkey, 28)
    camelliaF2(state, subkey, 32)
    state[2] ^= kw[4]
    state[3] ^= kw[5]
    state[0] ^= kw[6]
    state[1] ^= kw[7]
    int2bytes(state[2], out, outOff)
    int2bytes(state[3], out, outOff + 4)
    int2bytes(state[0], out, outOff + 8)
    int2bytes(state[1], out, outOff + 12)
    return BLOCK_SIZE
    }

    public func processBlock192or256(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let state: Array<Int64> = Array<Int64>(4)
    for (i in 0..4) {
        state[i] = bytes2int(in, inOff + (i * 4)) ^ kw[i]
    }
    camelliaF2(state, subkey, 0)
    camelliaF2(state, subkey, 4)
    camelliaF2(state, subkey, 8)
    camelliaFLs(state, ke, 0)
    camelliaF2(state, subkey, 12)
    camelliaF2(state, subkey, 16)
    camelliaF2(state, subkey, 20)
    camelliaFLs(state, ke, 4)
    camelliaF2(state, subkey, 24)
    camelliaF2(state, subkey, 28)
    camelliaF2(state, subkey, 32)
    camelliaFLs(state, ke, 8)
    camelliaF2(state, subkey, 36)
    camelliaF2(state, subkey, 40)
    camelliaF2(state, subkey, 44)
    state[2] ^= kw[4]
    state[3] ^= kw[5]
    state[0] ^= kw[6]
    state[1] ^= kw[7]
    int2bytes(state[2], out, outOff)
    int2bytes(state[3], out, outOff + 4)
    int2bytes(state[0], out, outOff + 8)
    int2bytes(state[1], out, outOff + 12)
    return BLOCK_SIZE
    }

    public func getAlgorithmName(): String {
    return "Camellia"
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("only simple KeyParameter expected.") {
    }
    setKey(forEncryption, ((KeyParameter)params).getKey())
    initialized = true
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(getAlgorithmName(), bitsOfSecurity(), params, Utils.getPurpose(forEncryption)))
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!initialized)        {
            throw new IllegalStateException("Camellia is not initialized") {
    }
    if ((inOff + BLOCK_SIZE) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + BLOCK_SIZE) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (_keySize == 16)        {
            return processBlock128(in, inOff, out, outOff) {
    }
    else        {
            return processBlock192or256(in, inOff, out, outOff);
        }
    }

    public func reset() {
    }

    public func bitsOfSecurity(): Int64 {
    return _keySize * 8
    }

}