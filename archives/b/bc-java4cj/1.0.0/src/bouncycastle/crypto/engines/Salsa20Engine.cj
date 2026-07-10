// Salsa20Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.Salsa20Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::MaxBytesExceededException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::SkippingStreamCipher
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use bouncycastle::util::Strings

class Salsa20Engine {

    public func packTauOrSigma(keyLength: Int64, state: Array<Int64>, stateOffset: Int64) {
    let tsOff: Int64 = (keyLength - 16) / 4
    state[stateOffset    ] = TAU_SIGMA[tsOff    ]
    state[stateOffset + 1] = TAU_SIGMA[tsOff + 1]
    state[stateOffset + 2] = TAU_SIGMA[tsOff + 2]
    state[stateOffset + 3] = TAU_SIGMA[tsOff + 3]
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    // * Salsa20 encryption and decryption is completely symmetrical, so the 'forEncryption' is
        * irrelevant for implementation purposes. (Like 90% of stream ciphers)
    // if (!(params instanceof ParametersWithIV))        {
            throw new IllegalArgumentException(getAlgorithmName() + " Init parameters must include an IV");
        }
    let ivParams: ParametersWithIV = (params as ParametersWithIV)
    let iv: Array<Int8> = ivParams.getIV()
    if (iv == null || iv.size != getNonceSize())        {
            throw new IllegalArgumentException(getAlgorithmName() + " requires exactly " + getNonceSize()
                    + " bytes of IV") {
    }
    let keyParam: CipherParameters = ivParams.getParameters()
    if (keyParam == null)        {
            if (!initialised)
            {
                throw new IllegalStateException(getAlgorithmName() + " KeyParameter can not be null for first initialisation");
            }

            setKey(null, iv) {
    }
    else if (keyParam instanceof KeyParameter)        {
            byte[] key = ((KeyParameter)keyParam).getKey();

            setKey(key, iv);

            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(
                        this.getAlgorithmName(), key.size * 8, params, Utils.getPurpose(forEncryption)));
        }
    else        {
            throw new IllegalArgumentException(getAlgorithmName() + " Init parameters must contain a KeyParameter (or null for re-init)");
        }
    reset()
    initialised = true
    }

    public func getNonceSize(): Int64 {
    return 8
    }

    public func getAlgorithmName(): String {
    let name: String = "Salsa20"
    if (rounds != DEFAULT_ROUNDS) {
        name += "/" + rounds
    }
    return name
    }

    public func returnByte(in: Int8): Int8 {
    if (limitExceeded())        {
            throw new MaxBytesExceededException("2^70 byte limit per IV; Change IV") {
    }
    let out: Int8 = (keyStream[index]^in).toInt8()
    index = (index + 1) & 63
    if (index == 0)        {
            advanceCounter();
            generateKeyStream(keyStream) {
    }
    return out
    }

    public func advanceCounter(diff: Int64) {
    let hi: Int64 = (diff >>> 32).toInt64()
    let lo: Int64 = diff.toInt64()
    if (hi > 0) {
        engineState[9] += hi
    }
    let oldState: Int64 = engineState[8]
    engineState[8] += lo
    // unsigned carry: the low counter word wrapped past 2^32 iff its unsigned value decreased
    decreased        if ((engineState[8] & 0xffffffffL) < (oldState & 0xffffffffL))        {
            engineState[9]++;
        }
    }

    public func retreatCounter(diff: Int64) {
    let hi: Int64 = (diff >>> 32).toInt64()
    let lo: Int64 = diff.toInt64()
    if (hi != 0)        {
            if ((engineState[9] & 0xffffffffL) >= (hi & 0xffffffffL))
            {
                engineState[9] -= hi;
            }
            else
            {
                throw new IllegalStateException("attempt to reduce counter past zero.") {
        ;
            }
    }
    if ((engineState[8] & 0xffffffffL) >= (lo & 0xffffffffL)) {
        engineState[8] -= lo
    }
    else        {
            if (engineState[9] != 0)
            {
                --engineState[9];
                engineState[8] -= lo;
            }
            else
            {
                throw new IllegalStateException("attempt to reduce counter past zero.");
            }
        }
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!initialised)        {
            throw new IllegalStateException(getAlgorithmName() + " not initialised") {
    }
    if ((inOff + len) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + len) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (limitExceeded(len))        {
            throw new MaxBytesExceededException("2^70 byte limit per IV would be exceeded; Change IV") {
    }
    for (i in 0..len) {
        out[i + outOff] = (byte)(keyStream[index] ^ in[i + inOff])
        index = (index + 1) & 63
        if (index == 0)            {
                advanceCounter();
                generateKeyStream(keyStream) {
        }
    }
    return len
    }

    public func skip(numberOfBytes: Int64): Int64 {
    if (numberOfBytes >= 0)        {
            long remaining = numberOfBytes;

            if (remaining >= 64)
            {
                long count = remaining / 64;

                advanceCounter(count);

                remaining -= count * 64;
            }

            int oldIndex = index;

            index = (index + (int)remaining) & 63;

            if (index < oldIndex)
            {
                advanceCounter() {
        ;
            }
    }
    else        {
            long remaining = -numberOfBytes;

            if (remaining >= 64)
            {
                long count = remaining / 64;

                retreatCounter(count);

                remaining -= count * 64;
            }

            for (long i = 0; i < remaining; i++)
            {
                if (index == 0)
                {
                    retreatCounter();
                }

                index = (index - 1) & 63;
            }
        }
    generateKeyStream(keyStream)
    return numberOfBytes
    }

    public func seekTo(position: Int64): Int64 {
    reset()
    return skip(position)
    }

    public func getPosition(): Int64 {
    return getCounter() * 64 + index
    }

    public func reset() {
    index = 0
    resetLimitCounter()
    resetCounter()
    generateKeyStream(keyStream)
    }

    public func getCounter(): Int64 {
    return ((long)engineState[9] << 32) | (engineState[8] & 0xffffffffL)
    }

    public func resetCounter() {
    engineState[8] = engineState[9] = 0
    }

    public func setKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    if (keyBytes != null)        {
            if ((keyBytes.size != 16) && (keyBytes.size != 32))
            {
                throw new IllegalArgumentException(getAlgorithmName() + " requires 128 bit or 256 bit key");
            }

            int tsOff = (keyBytes.size - 16) / 4;
            engineState[0 ] = TAU_SIGMA[tsOff    ];
            engineState[5 ] = TAU_SIGMA[tsOff + 1];
            engineState[10] = TAU_SIGMA[tsOff + 2];
            engineState[15] = TAU_SIGMA[tsOff + 3];

            // Key
            Pack.littleEndianToInt(keyBytes, 0, engineState, 1, 4);
            Pack.littleEndianToInt(keyBytes, keyBytes.size - 16, engineState, 11, 4) {
    }
    // IV
    // IV
    Pack.littleEndianToInt(ivBytes, 0, engineState, 6, 2)
    }

    public func generateKeyStream(output: Array<Int8>) {
    salsaCore(rounds, engineState, x)
    Pack.intToLittleEndian(x, output, 0)
    }

    static public func salsaCore(rounds: Int64, input: Array<Int64>, x: Array<Int64>) {
    if (input.size != 16)        {
            throw new IllegalArgumentException() {
    }
    if (x.size != 16)        {
            throw new IllegalArgumentException() {
    }
    if (rounds % 2 != 0)        {
            throw new IllegalArgumentException("Number of rounds must be even") {
    }
    let x00: Int64 = input[ 0]
    let x01: Int64 = input[ 1]
    let x02: Int64 = input[ 2]
    let x03: Int64 = input[ 3]
    let x04: Int64 = input[ 4]
    let x05: Int64 = input[ 5]
    let x06: Int64 = input[ 6]
    let x07: Int64 = input[ 7]
    let x08: Int64 = input[ 8]
    let x09: Int64 = input[ 9]
    let x10: Int64 = input[10]
    let x11: Int64 = input[11]
    let x12: Int64 = input[12]
    let x13: Int64 = input[13]
    let x14: Int64 = input[14]
    let x15: Int64 = input[15]
    var i = rounds
    while (i > 0) {
        x04 ^= Integers.rotateLeft(x00 + x12, 7)
        x08 ^= Integers.rotateLeft(x04 + x00, 9)
        x12 ^= Integers.rotateLeft(x08 + x04, 13)
        x00 ^= Integers.rotateLeft(x12 + x08, 18)
        x09 ^= Integers.rotateLeft(x05 + x01, 7)
        x13 ^= Integers.rotateLeft(x09 + x05, 9)
        x01 ^= Integers.rotateLeft(x13 + x09, 13)
        x05 ^= Integers.rotateLeft(x01 + x13, 18)
        x14 ^= Integers.rotateLeft(x10 + x06, 7)
        x02 ^= Integers.rotateLeft(x14 + x10, 9)
        x06 ^= Integers.rotateLeft(x02 + x14, 13)
        x10 ^= Integers.rotateLeft(x06 + x02, 18)
        x03 ^= Integers.rotateLeft(x15 + x11, 7)
        x07 ^= Integers.rotateLeft(x03 + x15, 9)
        x11 ^= Integers.rotateLeft(x07 + x03, 13)
        x15 ^= Integers.rotateLeft(x11 + x07, 18)
        x01 ^= Integers.rotateLeft(x00 + x03, 7)
        x02 ^= Integers.rotateLeft(x01 + x00, 9)
        x03 ^= Integers.rotateLeft(x02 + x01, 13)
        x00 ^= Integers.rotateLeft(x03 + x02, 18)
        x06 ^= Integers.rotateLeft(x05 + x04, 7)
        x07 ^= Integers.rotateLeft(x06 + x05, 9)
        x04 ^= Integers.rotateLeft(x07 + x06, 13)
        x05 ^= Integers.rotateLeft(x04 + x07, 18)
        x11 ^= Integers.rotateLeft(x10 + x09, 7)
        x08 ^= Integers.rotateLeft(x11 + x10, 9)
        x09 ^= Integers.rotateLeft(x08 + x11, 13)
        x10 ^= Integers.rotateLeft(x09 + x08, 18)
        x12 ^= Integers.rotateLeft(x15 + x14, 7)
        x13 ^= Integers.rotateLeft(x12 + x15, 9)
        x14 ^= Integers.rotateLeft(x13 + x12, 13)
        x15 ^= Integers.rotateLeft(x14 + x13, 18)
        i -= 2
    }
    x[ 0] = x00 + input[ 0]
    x[ 1] = x01 + input[ 1]
    x[ 2] = x02 + input[ 2]
    x[ 3] = x03 + input[ 3]
    x[ 4] = x04 + input[ 4]
    x[ 5] = x05 + input[ 5]
    x[ 6] = x06 + input[ 6]
    x[ 7] = x07 + input[ 7]
    x[ 8] = x08 + input[ 8]
    x[ 9] = x09 + input[ 9]
    x[10] = x10 + input[10]
    x[11] = x11 + input[11]
    x[12] = x12 + input[12]
    x[13] = x13 + input[13]
    x[14] = x14 + input[14]
    x[15] = x15 + input[15]
    }

    public func resetLimitCounter() {
    cW0 = 0
    cW1 = 0
    cW2 = 0
    }

    public func limitExceeded(): Bool {
    if (++cW0 == 0)        {
            if (++cW1 == 0)
            {
                return (++cW2 & 0x20) != 0;          // 2^(32 + 32 + 6) {
        }
    }
    return false
    }

}