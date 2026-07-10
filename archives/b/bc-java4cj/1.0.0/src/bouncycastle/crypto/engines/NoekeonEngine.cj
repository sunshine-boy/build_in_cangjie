// NoekeonEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.NoekeonEngine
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

class NoekeonEngine {

    public func getAlgorithmName(): String {
    return "Noekeon"
    }

    public func getBlockSize(): Int64 {
    return SIZE
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException(
                "invalid parameter passed to Noekeon init - " + params.type.getName()) {
    }
    let p: KeyParameter = (params as KeyParameter)
    let key: Array<Int8> = p.getKey()
    if (key.size != 16)        {
            throw new IllegalArgumentException("Key length not 128 bits.") {
    }
    Pack.bigEndianToInt(key, 0, k, 0, 4)
    if (!forEncryption)        {
            // theta(k, new int[]{ 0x00, 0x00, 0x00, 0x00 });
            {
                int a0 = k[0], a1 = k[1], a2 = k[2], a3 = k[3];

                int t02 = a0 ^ a2;
                t02 ^= Integers.rotateLeft(t02, 8) ^ Integers.rotateLeft(t02, 24);

                int t13 = a1 ^ a3;
                t13 ^= Integers.rotateLeft(t13, 8) ^ Integers.rotateLeft(t13, 24) {
        ;

                a0 ^= t13;
                a1 ^= t02;
                a2 ^= t13;
                a3 ^= t02;

                k[0] = a0; k[1] = a1; k[2] = a2; k[3] = a3;
            }
    }
    this._forEncryption = forEncryption
    this._initialised = true
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!_initialised)        {
            throw new IllegalStateException(getAlgorithmName() + " not initialised") {
    }
    if (inOff > in.size - SIZE)        {
            throw new DataLengthException("input buffer too short") {
    }
    if (outOff > out.size - SIZE)        {
            throw new OutputLengthException("output buffer too short") {
    }
    return (if(_forEncryption) { encryptBlock(in, inOff, out, outOff) } else { decryptBlock(in, inOff, out, outOff) })
    }

    public func reset() {
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let a0: Int64 = Pack.bigEndianToInt(in, inOff)
    let a1: Int64 = Pack.bigEndianToInt(in, inOff + 4)
    let a2: Int64 = Pack.bigEndianToInt(in, inOff + 8)
    let a3: Int64 = Pack.bigEndianToInt(in, inOff + 12)
    let k0: Int64 = k[0], k1 = k[1], k2 = k[2], k3 = k[3]
    let round: Int64 = 0
    while ()        {
            a0 ^= roundConstants[round] & 0xFF) {
        {
                int t02 = a0 ^ a2;
                t02 ^= Integers.rotateLeft(t02, 8) ^ Integers.rotateLeft(t02, 24);

                a0 ^= k0;
                a1 ^= k1;
                a2 ^= k2;
                a3 ^= k3;

                int t13 = a1 ^ a3;
                t13 ^= Integers.rotateLeft(t13, 8) ^ Integers.rotateLeft(t13, 24);

                a0 ^= t13;
                a1 ^= t02;
                a2 ^= t13;
                a3 ^= t02;
            }
        if (++round > SIZE) {
            break
        }
        // pi1(a);
        // pi1(a);
        {
                a1 = Integers.rotateLeft(a1, 1);
                a2 = Integers.rotateLeft(a2, 5);
                a3 = Integers.rotateLeft(a3, 2);
            }
        // gamma(a);
        // gamma(a);
        {
                int t = a3;
                a1 ^= a3 | a2;
                a3 = a0 ^ (a2 & ~a1);

                a2 = t ^ ~a1 ^ a2 ^ a3;

                a1 ^= a3 | a2;
                a0 = t ^ (a2 & a1);
            }
        // pi2(a);
        // pi2(a);
        {
                a1 = Integers.rotateLeft(a1, 31);
                a2 = Integers.rotateLeft(a2, 27);
                a3 = Integers.rotateLeft(a3, 30);
            }
        // theta(a, k
    }
    Pack.intToBigEndian(a0, out, outOff)
    Pack.intToBigEndian(a1, out, outOff + 4)
    Pack.intToBigEndian(a2, out, outOff + 8)
    Pack.intToBigEndian(a3, out, outOff + 12)
    return SIZE
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let a0: Int64 = Pack.bigEndianToInt(in, inOff)
    let a1: Int64 = Pack.bigEndianToInt(in, inOff + 4)
    let a2: Int64 = Pack.bigEndianToInt(in, inOff + 8)
    let a3: Int64 = Pack.bigEndianToInt(in, inOff + 12)
    let k0: Int64 = k[0], k1 = k[1], k2 = k[2], k3 = k[3]
    let round: Int64 = SIZE
    while ()        {
            // theta(a, k)) {
        ^ Integers.rotateLeft(t02, 24)
        a0 ^= k0
        a1 ^= k1
        a2 ^= k2
        a3 ^= k3
        let t13: Int64 = a1 ^ a3
        t13 ^= Integers.rotateLeft(t13, 8) ^ Integers.rotateLeft(t13, 24)
        a0 ^= t13
        a1 ^= t02
        a2 ^= t13
        a3 ^= t02
        }

            a0 ^= roundConstants[round] & 0xFF;

            if (--round < 0)
            {                break
        }

            // pi1(a);
            {                a1 = Integers.rotateLeft(a1, 1)
        a2 = Integers.rotateLeft(a2, 5)
        a3 = Integers.rotateLeft(a3, 2)
        }

            // gamma(a);
            {                int t = a3
        a1 ^= a3 | a2
        a3 = a0 ^ (a2 & ~a1)
        a2 = t ^ ~a1 ^ a2 ^ a3
        a1 ^= a3 | a2
        a0 = t ^ (a2 & a1)
        }

            // pi2(a);
            {                a1 = Integers.rotateLeft(a1, 31)
        a2 = Integers.rotateLeft(a2, 27)
        a3 = Integers.rotateLeft(a3, 30)
        }
        {
                int t02 = a0 ^ a2;
                t02 ^= Integers.rotateLeft(t02, 8
    }
    Pack.intToBigEndian(a0, out, outOff)
    Pack.intToBigEndian(a1, out, outOff + 4)
    Pack.intToBigEndian(a2, out, outOff + 8)
    Pack.intToBigEndian(a3, out, outOff + 12)
    return SIZE
    }

}