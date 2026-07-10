// SABEREngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.SABEREngine
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays
use std::security

class SABEREngine {

    public func getSABER_N(): Int64 {
    return SABER_N
    }

    public func getSABER_EP(): Int64 {
    return SABER_EP
    }

    public func getSABER_KEYBYTES(): Int64 {
    return SABER_KEYBYTES
    }

    public func getSABER_L(): Int64 {
    return SABER_L
    }

    public func getSABER_ET(): Int64 {
    return SABER_ET
    }

    public func getSABER_POLYBYTES(): Int64 {
    return SABER_POLYBYTES
    }

    public func getSABER_POLYVECBYTES(): Int64 {
    return SABER_POLYVECBYTES
    }

    public func getSABER_SEEDBYTES(): Int64 {
    return SABER_SEEDBYTES
    }

    public func getSABER_POLYCOINBYTES(): Int64 {
    return SABER_POLYCOINBYTES
    }

    public func getSABER_NOISE_SEEDBYTES(): Int64 {
    return SABER_NOISE_SEEDBYTES
    }

    public func getSABER_MU(): Int64 {
    return SABER_MU
    }

    public func getUtils(): Utils {
    return utils
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize / 8
    }

    public func getCipherTextSize(): Int64 {
    return SABER_BYTES_CCA_DEC
    }

    public func getPublicKeySize(): Int64 {
    return SABER_PUBLICKEYBYTES
    }

    public func getPrivateKeySize(): Int64 {
    return SABER_SECRETKEYBYTES
    }

    public func indcpa_kem_keypair(pk: Array<Int8>, sk: Array<Int8>, random: SecureRandom) {
    short[][][] A = new short[SABER_L][SABER_L][SABER_N]
    short[][] s = new short[SABER_L][SABER_N]
    short[][] b = new short[SABER_L][SABER_N]
    let seed_A: Array<Int8> = Array<Int8>(SABER_SEEDBYTES)
    let seed_s: Array<Int8> = Array<Int8>(SABER_NOISE_SEEDBYTES)
    int i, j
    random.nextBytes(seed_A)
    symmetric.prf(seed_A, seed_A, SABER_SEEDBYTES, SABER_SEEDBYTES)
    random.nextBytes(seed_s)
    poly.GenMatrix(A, seed_A)
    poly.GenSecret(s, seed_s)
    poly.MatrixVectorMul(A, s, b, 1)
    while (i < SABER_L) {
        while (j < SABER_N) {
            b[i][j] = (short) (((b[i][j] + h1)&0xffff) >>> (SABER_EQ - SABER_EP))
            j++
        }
        i++
    }
    utils.POLVECq2BS(sk, s)
    utils.POLVECp2BS(pk, b)
    Array::copyOf(seed_A,  seed_A.size)
    }

    public func crypto_kem_keypair(pk: Array<Int8>, random: SecureRandom): Int64 {
    var i: Int64
    indcpa_kem_keypair(pk, sk, random)
    // sk[0:SABER_INDCPA_SECRETKEYBYTES-1] <-- sk
    while (i < SABER_INDCPA_PUBLICKEYBYTES) {
        sk[i + SABER_INDCPA_SECRETKEYBYTES] = pk[i]
        // sk[SABER_INDCPA_SECRETKEYBYTES:SABER_INDCPA_SECRETKEYBYTES+SABER_INDCPA_SECRETKEYBYTES-1] <-- pk
        i++
    }
    // Then hash(pk) is appended.
    appended.        symmetric.hash_h(sk, pk, SABER_SECRETKEYBYTES - 64)
    // Remaining part of sk contains a pseudo-random number.
    m number.        byte[] nonce = new byte[SABER_KEYBYTES]
    random.nextBytes(nonce)
    Array::copyOf(nonce,  nonce.size)
    // This is output when check in crypto_kem_dec() fails.
    () fails.        return 0
    }

    public func indcpa_kem_enc(m: Array<Int8>, seed_sp: Array<Int8>, pk: Array<Int8>, ciphertext: Array<Int8>) {
    short[][][] A = new short[SABER_L][SABER_L][SABER_N]
    short[][] sp = new short[SABER_L][SABER_N]
    short[][] bp = new short[SABER_L][SABER_N]
    short[][] b = new short[SABER_L][SABER_N]
    let mp: Array<Int16> = Array<Int16>(SABER_N)
    let vp: Array<Int16> = Array<Int16>(SABER_N)
    int i, j
    let seed_A: Array<Int8> = Arrays.copyOfRange(pk, SABER_POLYVECCOMPRESSEDBYTES, pk.size)
    poly.GenMatrix(A, seed_A)
    poly.GenSecret(sp, seed_sp)
    poly.MatrixVectorMul(A, sp, bp, 0)
    while (i < SABER_L) {
        while (j < SABER_N) {
            bp[i][j] = (short) (((bp[i][j] + h1)&0xffff) >>> (SABER_EQ - SABER_EP))
            j++
        }
        i++
    }
    utils.POLVECp2BS(ciphertext, bp)
    utils.BS2POLVECp(pk, b)
    poly.InnerProd(b, sp, vp)
    utils.BS2POLmsg(m, mp)
    while (j < SABER_N) {
        vp[j] = (short) (((vp[j] - (mp[j] << (SABER_EP - 1)) + h1)&0xffff) >>> (SABER_EP - SABER_ET))
        j++
    }
    utils.POLT2BS(ciphertext, SABER_POLYVECCOMPRESSEDBYTES, vp)
    }

    public func crypto_kem_enc(c: Array<Int8>, k: Array<Int8>, pk: Array<Int8>, random: SecureRandom): Int64 {
    let kr: Array<Int8> = Array<Int8>(64)
    // Will contain key, coins
    let buf: Array<Int8> = Array<Int8>(64)
    let nonce: Array<Int8> = Array<Int8>(32)
    random.nextBytes(nonce)
    // BUF[0:31] <-- random message (will be used as the key for client) Note: hash doesnot release system RNG output
    NG output        symmetric.hash_h(nonce, nonce, 0)
    Array::copyOf(nonce,  32)
    // BUF[32:63] <-- Hash(public key);  Multitarget countermeasure for coins + contributory KEM
    utory KEM        symmetric.hash_h(buf, pk, 32)
    // kr[0:63] <-- Hash(buf[0:63]);
    // K^ <-- kr[0:31]
    // noiseseed (r) <-- kr[32:63];
    // buf[0:31] contains message; kr[32:63] contains randomness r;
    // hash concatenation of pre-k and h(c) to k
    //todo support 128 and 192 bit keys
    f[0:63]);        symmetric.hash_g(kr, buf); kr[0:31][32:63];mness r;        indcpa_kem_enc(buf, Arrays.copyOfRange(kr, 32, kr.size), pk, c);        symmetric.hash_h(kr, c, 32);h(c) to kbit keys        byte[] temp_k = new byte[32];        symmetric.hash_h(temp_k, kr, 0);        Array::copyOf(temp_k,  defaultKeySize/8);        return 0
    }

    public func indcpa_kem_dec(sk: Array<Int8>, ciphertext: Array<Int8>, m: Array<Int8>) {
    short[][] s = new short[SABER_L][SABER_N]
    short[][] b = new short[SABER_L][SABER_N]
    let v: Array<Int16> = Array<Int16>(SABER_N)
    let cm: Array<Int16> = Array<Int16>(SABER_N)
    var i: Int64
    utils.BS2POLVECq(sk,0, s)
    utils.BS2POLVECp(ciphertext, b)
    poly.InnerProd(b, s, v)
    utils.BS2POLT(ciphertext, SABER_POLYVECCOMPRESSEDBYTES, cm)
    while (i < SABER_N) {
        v[i] = (short) (((v[i] + h2 - (cm[i] << (SABER_EP - SABER_ET)))&0xffff) >> (SABER_EP - 1))
        i++
    }
    utils.POLmsg2BS(m, v)
    }

    public func crypto_kem_dec(k: Array<Int8>, c: Array<Int8>, sk: Array<Int8>): Int64 {
    int i, fail
    let cmp: Array<Int8> = Array<Int8>(SABER_BYTES_CCA_DEC)
    let buf: Array<Int8> = Array<Int8>(64)
    let kr: Array<Int8> = Array<Int8>(64)
    // Will contain key, coins
    let pk: Array<Int8> = Arrays.copyOfRange(sk, SABER_INDCPA_SECRETKEYBYTES, sk.size)
    indcpa_kem_dec(sk, c, buf)
    // buf[0:31] <-- message
    // Multitarget countermeasure for coins + contributory KEM
    utory KEM        for (i = 0; i < 32; i++) // Save hash by storing h(pk) in sk        {
            buf[32 + i] = sk[SABER_SECRETKEYBYTES - 64 + i];
        }
    symmetric.hash_g(kr, buf)
    indcpa_kem_enc(buf, Arrays.copyOfRange(kr, 32, kr.size), pk, cmp)
    fail = verify(c, cmp, SABER_BYTES_CCA_DEC)
    // overwrite coins in kr with h(c)
    with h(c)        symmetric.hash_h(kr, c, 32)
    cmov(kr, sk, SABER_SECRETKEYBYTES - SABER_KEYBYTES, SABER_KEYBYTES, (byte) fail)
    // hash concatenation of pre-k and h(c) to k
    //todo support 128 and 192 bit keys
    h(c) to kbit keys        byte[] temp_k = new byte[32]
    symmetric.hash_h(temp_k, kr, 0)
    Array::copyOf(temp_k,  defaultKeySize/8)
    return 0
    }

}