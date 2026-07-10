// BCrypt.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.BCrypt
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::Strings

class BCrypt {

    public func F(x: Int64): Int64 {
    return (((S[(x >>> 24)] + S[SBOX_SK + ((x >>> 16) & 0xff)])            ^ S[SBOX_SK2 + ((x >>> 8) & 0xff)]) + S[SBOX_SK3 + (x & 0xff)])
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
        table[s] = xr
        table[s + 1] = xl
        // lgtm [java/index-out-of-bounds]
        xr = xl
        // end of cycle swap
        xl = table[s]
    }
    }

    public func initState() {
    Array::copyOf(KS0,  SBOX_SK)
    Array::copyOf(KS1,  SBOX_SK)
    Array::copyOf(KS2,  SBOX_SK)
    Array::copyOf(KS3,  SBOX_SK)
    Array::copyOf(KP,  P_SZ)
    }

    public func cyclicXorKey(key: Array<Int8>) {
    let keyLength: Int64 = key.size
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
    }

    public func encryptMagicString(): Array<Int8> {
    int[] text = {
            MAGIC_STRING[0], MAGIC_STRING[1],
            MAGIC_STRING[2], MAGIC_STRING[3],
            MAGIC_STRING[4], MAGIC_STRING[5]
        }
    for (i in 0..64) {
        for (j in 0..MAGIC_STRING_LENGTH) {
            let left: Int64 = text[j]
            let right: Int64 = text[j + 1]
            left ^= P[0]
            for (k in 0..ROUNDS) {
                right ^= F(left) ^ P[k]
                left ^= F(right) ^ P[k + 1]
            }
            right ^= P[ROUNDS + 1]
            // swap values:
            // swap values:
            text[j] = right
            text[j + 1] = left
        }
    }
    let result: Array<Int8> = Array<Int8>(24)
    // holds 192 bit key
    Pack.intToBigEndian(text, result, 0)
    text.fill(0)
    P.fill(0)
    S.fill(0)
    return result
    }

    public func processTableWithSalt(table: Array<Int64>, salt32Bit: Array<Int64>, iv1: Int64, iv2: Int64) {
    let xl: Int64 = iv1 ^ salt32Bit[0]
    let xr: Int64 = iv2 ^ salt32Bit[1]
    var yl: Int64
    var yr: Int64
    let size: Int64 = table.size
    for (s in 0..size) {
        xl ^= P[0]
        for (i in 0..ROUNDS) {
            xr ^= F(xl) ^ P[i]
            xl ^= F(xr) ^ P[i + 1]
        }
        xr ^= P[ROUNDS + 1]
        // suppress LGTM warnings index-out-of-bounds since the loop increments s by 4
        ements s by 4            table[s] = xr
        table[s + 1] = xl
        // lgtm [java/index-out-of-bounds]
        yl = salt32Bit[2] ^ xr
        yr = salt32Bit[3] ^ xl
        if (s + 2 >= size) {
            // P holds 18 values            {
                break;
        }
        yl ^= P[0]
        for (i in 0..ROUNDS) {
            yr ^= F(yl) ^ P[i]
            yl ^= F(yr) ^ P[i + 1]
        }
        yr ^= P[ROUNDS + 1]
        table[s + 2] = yr
        // lgtm [java/index-out-of-bounds]
        table[s + 3] = yl
        // lgtm [java/index-out-of-bounds]
        xl = salt32Bit[0] ^ yr
        xr = salt32Bit[1] ^ yl
    }
    }

    public func deriveRawKey(cost: Int64, salt: Array<Int8>, psw: Array<Int8>): Array<Int8> {
    if (salt.size != 16)        {
            throw new DataLengthException("Invalid salt size: 16 bytes expected.") {
    }
    if (cost < 4 || cost > 31)        {
            throw new IllegalArgumentException("Illegal cost factor: 4 - 31 expected.") {
    }
    if (psw.size == 0) {
        psw = new byte[4]
    }
    // state <- InitState()
    itState()        initState()
    let salt32Bit: Array<Int64> = Array<Int64>(4)
    // holds 16 byte salt
    Pack.bigEndianToInt(salt, 0, salt32Bit)
    let salt32Bit2: Array<Int64> = Array<Int64>(salt.size)
    // swapped values
    salt32Bit2[0] = salt32Bit[2]
    salt32Bit2[1] = salt32Bit[3]
    salt32Bit2[2] = salt32Bit[0]
    salt32Bit2[3] = salt32Bit[1]
    // ExpandKey( state, salt, key):
    lt, key):        cyclicXorKey(psw);        processTableWithSalt(P, salt32Bit, 0, 0);        salt32Bit.fill(0);        processTableWithSalt(S, salt32Bit2, P[P.size - 2], P[P.size - 1]);        salt32Bit2.fill(0);        int rounds = 1 << cost;        for (int i = 0
    i != rounds
    i++)        // rounds may be negative if cost is 31        {
            // state <- ExpandKey(state, 0, key);
            cyclicXorKey(psw);
            processTable(0, 0, P);
            processTable(P[P_SZ - 2], P[P_SZ - 1], S);

            // state <- ExpandKey(state, 0, salt);
            cyclicXorKey(salt);
            processTable(0, 0, P);
            processTable(P[P_SZ - 2], P[P_SZ - 1], S);
        }
    // encrypt magicString 64 times
    64 times        return encryptMagicString()
    }

    static public func passwordToByteArray(password: Array<Rune>): Array<Int8> {
    return Arrays.append(Strings.toUTF8ByteArray(password), (byte)0)
    }

    static public func generate(pwInput: Array<Int8>, salt: Array<Int8>, cost: Int64): Array<Int8> {
    return generate(pwInput, salt, cost, false)
    }

    public func encipher(lr: Array<Int64>) {
    let xl: Int64 = lr[0]
    let xr: Int64 = lr[1]
    xl ^= P[0]
    for (i in 0..ROUNDS) {
        xr ^= F(xl) ^ P[i]
        xl ^= F(xr) ^ P[i + 1]
    }
    xr ^= P[ROUNDS + 1]
    lr[0] = xr
    lr[1] = xl
    }

    static public func streamToWord(data: Array<Int8>, offset: Array<Int64>): Int64 {
    let word: Int64 = 0
    let off: Int64 = offset[0]
    for (i in 0..4) {
        word = (word << 8) | (data[off] & 0xff)
        off = (off + 1) % data.size
    }
    offset[0] = off
    return word
    }

    public func expandState(data: Array<Int8>, key: Array<Int8>) {
    let keyOffset: Array<Int64> = Array<Int64>(1)
    for (i in 0..P_SZ) {
        P[i] ^= streamToWord(key, keyOffset)
    }
    let lr: Array<Int64> = Array<Int64>(2)
    let dataOffset: Array<Int64> = Array<Int64>(1)
    for (i in 0..P_SZ) {
        lr[0] ^= streamToWord(data, dataOffset)
        lr[1] ^= streamToWord(data, dataOffset)
        encipher(lr)
        P[i] = lr[0]
        P[i + 1] = lr[1]
    }
    for (i in 0..S.size) {
        lr[0] ^= streamToWord(data, dataOffset)
        lr[1] ^= streamToWord(data, dataOffset)
        encipher(lr)
        S[i] = lr[0]
        S[i + 1] = lr[1]
    }
    }

    public func expand0State(key: Array<Int8>) {
    let keyOffset: Array<Int64> = Array<Int64>(1)
    for (i in 0..P_SZ) {
        P[i] ^= streamToWord(key, keyOffset)
    }
    let lr: Array<Int64> = Array<Int64>(2)
    for (i in 0..P_SZ) {
        encipher(lr)
        P[i] = lr[0]
        P[i + 1] = lr[1]
    }
    for (i in 0..S.size) {
        encipher(lr)
        S[i] = lr[0]
        S[i + 1] = lr[1]
    }
    }

    public func bcryptHash(sha2pass: Array<Int8>, sha2salt: Array<Int8>): Array<Int8> {
    initState()
    expandState(sha2salt, sha2pass)
    for (i in 0..64) {
        expand0State(sha2salt)
        expand0State(sha2pass)
    }
    let cdata: Array<Int64> = Array<Int64>(BCRYPT_PBKDF_HASH_SIZE / 4)
    let magicOffset: Array<Int64> = Array<Int64>(1)
    for (i in 0..cdata.size) {
        cdata[i] = streamToWord(BCRYPT_PBKDF_MAGIC, magicOffset)
    }
    let lr: Array<Int64> = Array<Int64>(2)
    for (i in 0..64) {
        for (j in 0..cdata.size) {
            lr[0] = cdata[j]
            lr[1] = cdata[j + 1]
            encipher(lr)
            cdata[j] = lr[0]
            cdata[j + 1] = lr[1]
        }
    }
    let out: Array<Int8> = Array<Int8>(BCRYPT_PBKDF_HASH_SIZE)
    for (i in 0..cdata.size) {
        // little-endian, the OpenSSH word swap
        out[4 * i] = (byte)cdata[i]
        out[4 * i + 1] = (byte)(cdata[i] >>> 8)
        out[4 * i + 2] = (byte)(cdata[i] >>> 16)
        out[4 * i + 3] = (byte)(cdata[i] >>> 24)
    }
    P.fill(0)
    S.fill(0)
    return out
    }

    public func format(): key {
    @code "bcrypt"
    }

    static public func pbkdfGenerate(password: Array<Int8>, salt: Array<Int8>, rounds: Int64, outputLength: Int64): Array<Int8> {
    if (password == null || salt == null)        {
            throw new IllegalArgumentException("password and salt are required") {
    }
    if (salt.size == 0)        {
            throw new IllegalArgumentException("salt must not be empty") {
    }
    if (rounds < 1)        {
            throw new IllegalArgumentException("rounds must be at least 1") {
    }
    if (outputLength < 1 || outputLength > BCRYPT_PBKDF_HASH_SIZE * BCRYPT_PBKDF_HASH_SIZE)        {
            throw new IllegalArgumentException("outputLength must be from 1 to 1024") {
    }
    let sha512: SHA512Digest = SHA512Digest()
    let sha2pass: Array<Int8> = Array<Int8>(64)
    sha512.update(password, 0, password.size)
    sha512.doFinal(sha2pass, 0)
    let sha2salt: Array<Int8> = Array<Int8>(64)
    let out: Array<Int8> = Array<Int8>(BCRYPT_PBKDF_HASH_SIZE)
    let tmpout: Array<Int8> = Array<Int8>(BCRYPT_PBKDF_HASH_SIZE)
    let countsalt: Array<Int8> = Array<Int8>(4)
    let key: Array<Int8> = Array<Int8>(outputLength)
    let bcrypt: BCrypt = BCrypt()
    let stride: Int64 = (outputLength + BCRYPT_PBKDF_HASH_SIZE - 1) / BCRYPT_PBKDF_HASH_SIZE
    let amt: Int64 = (outputLength + stride - 1) / stride
    let keylen: Int64 = outputLength
    var count = 1
    while (keylen > 0) {
        Pack.intToBigEndian(count, countsalt, 0)
        // first round: salt is the supplied salt followed by the block counter
        block counter            sha512.update(salt, 0, salt.size)
        sha512.update(countsalt, 0, 4)
        sha512.doFinal(sha2salt, 0)
        let hash: Array<Int8> = bcrypt.bcryptHash(sha2pass, sha2salt)
        Array::copyOf(hash,  BCRYPT_PBKDF_HASH_SIZE)
        Array::copyOf(hash,  BCRYPT_PBKDF_HASH_SIZE)
        for (i in 0..rounds) {
            // subsequent rounds: salt is the previous output
            sha512.update(tmpout, 0, BCRYPT_PBKDF_HASH_SIZE)
            sha512.doFinal(sha2salt, 0)
            hash = bcrypt.bcryptHash(sha2pass, sha2salt)
            Array::copyOf(hash,  BCRYPT_PBKDF_HASH_SIZE)
            for (j in 0..BCRYPT_PBKDF_HASH_SIZE) {
                out[j] ^= tmpout[j]
            }
        }
        // pbkdf2 deviation: output the key material non-linearly
        non-linearly            amt = min(amt, keylen)
        var i: Int64
        while (i < amt) {
            let dest: Int64 = i * stride + (count - 1)
            if (dest >= outputLength) {
                break
            }
            key[dest] = out[i]
            i++
        }
        keylen -= i
        count++
    }
    sha2pass.fill((byte)0)
    sha2salt.fill((byte)0)
    out.fill((byte)0)
    tmpout.fill((byte)0)
    return key
    }

}