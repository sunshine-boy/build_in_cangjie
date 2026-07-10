// WhirlpoolDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.WhirlpoolDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class WhirlpoolDigest {

    static public func mulX(input: Int64): Int64 {
    return (input << 1) ^ (-(input >>> 7) & REDUCTION_POLYNOMIAL)
    }

    static public func packIntoLong(b7: Int64, b6: Int64, b5: Int64, b4: Int64, b3: Int64, b2: Int64, b1: Int64, b0: Int64): Int64 {
    return ((long)b7 << 56) ^               ((long)b6 << 48) ^               ((long)b5 << 40) ^               ((long)b4 << 32) ^               ((long)b3 << 24) ^               ((long)b2 << 16) ^               ((long)b1 <<  8) ^               b0
    }

    public func getAlgorithmName(): String {
    return "Whirlpool"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH_BYTES
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    // sets out[outOff] .. out[outOff+DIGEST_LENGTH_BYTES]
    H_BYTES]        finish()
    Pack.longToBigEndian(_hash, out, outOff)
    reset()
    return getDigestSize()
    }

    public func reset() {
    // set variables to null, blank, whatever
    let _bufferPos: whatever = 0
    _bitCount.fill((short)0)
    _buffer.fill((byte)0)
    _hash.fill(0)
    _K.fill(0)
    _L.fill(0)
    _block.fill(0)
    _state.fill(0)
    }

    public func processFilledBuffer(in: Array<Int8>, inOff: Int64) {
    // copies into the block...
    block...        Pack.bigEndianToLong(_buffer, 0, _block)
    processBlock()
    _bufferPos = 0
    _buffer.fill((byte)0)
    }

    public func processBlock() {
    // buffer contents have been transferred to the _block[] array via processFilledBuffer
    // compute and apply K^0
    edBufferapply K^0        for (int i = 0; i < 8; i++)        {
            _state[i] = _block[i] ^ (_K[i] = _hash[i]);
        }
    // iterate over the rounds
    he rounds        for (int round = 1; round <= ROUNDS; round++)        {
            for (int i = 0; i < 8; i++)
            {
                _L[i] = 0;
                _L[i] ^= C0[(int)(_K[(i - 0) & 7] >>> 56) & 0xff];
                _L[i] ^= C1[(int)(_K[(i - 1) & 7] >>> 48) & 0xff];
                _L[i] ^= C2[(int)(_K[(i - 2) & 7] >>> 40) & 0xff];
                _L[i] ^= C3[(int)(_K[(i - 3) & 7] >>> 32) & 0xff];
                _L[i] ^= C4[(int)(_K[(i - 4) & 7] >>> 24) & 0xff];
                _L[i] ^= C5[(int)(_K[(i - 5) & 7] >>> 16) & 0xff];
                _L[i] ^= C6[(int)(_K[(i - 6) & 7] >>>  8) & 0xff];
                _L[i] ^= C7[(int)(_K[(i - 7) & 7]) & 0xff];
            }

            Array::copyOf(_L,  _K.size);

            _K[0] ^= _rc[round];

            // apply the round transformation
            for (int i = 0; i < 8; i++)
            {
                _L[i] = _K[i];

                _L[i] ^= C0[(int)(_state[(i - 0) & 7] >>> 56) & 0xff];
                _L[i] ^= C1[(int)(_state[(i - 1) & 7] >>> 48) & 0xff];
                _L[i] ^= C2[(int)(_state[(i - 2) & 7] >>> 40) & 0xff];
                _L[i] ^= C3[(int)(_state[(i - 3) & 7] >>> 32) & 0xff];
                _L[i] ^= C4[(int)(_state[(i - 4) & 7] >>> 24) & 0xff];
                _L[i] ^= C5[(int)(_state[(i - 5) & 7] >>> 16) & 0xff];
                _L[i] ^= C6[(int)(_state[(i - 6) & 7] >>> 8) & 0xff];
                _L[i] ^= C7[(int)(_state[(i - 7) & 7]) & 0xff];
            }

            // save the current state
            Array::copyOf(_L,  _state.size);
        }
    // apply Miuaguchi-Preneel compression
    mpression        for (int i = 0; i < 8; i++)        {
            _hash[i] ^= _state[i] ^ _block[i];
        }
    }

    public func update(in: Int8) {
    _buffer[_bufferPos] = in
    if (++_bufferPos == _buffer.size)        {
            processFilledBuffer(_buffer, 0) {
    }
    increment()
    }

    public func increment() {
    let carry: Int64 = 0
    var i = _bitCount.size - 1
    while (i >= 0) {
        let sum: Int64 = (_bitCount[i] & 0xff) + EIGHT[i] + carry
        carry = sum >>> 8
        _bitCount[i] = (short)(sum & 0xff)
        i--
    }
    }

    public func finish() {
    // * this makes a copy of the current bit length. at the expense of an
         * object creation of 32 bytes rather than providing a _stopCounting
         * boolean which was the alternative I could think of.
    // byte[] bitLength = copyBitLength();
    _buffer[_bufferPos] |= 0x80
    if (++_bufferPos == _buffer.size)        {
            processFilledBuffer(_buffer, 0) {
    }
    // * Final block contains 
         * [ ... data .... ][0][0][0][ length ]
         * 
         * if [ length ] cannot fit.  Need to create a new block.
    // if (_bufferPos > 32)        {
            while (_bufferPos != 0)
            {
                update((byte)0);
            }
        }        while (_bufferPos <= 32)        {
            update((byte)0);
        }
    // copy the length information to the final 32 bytes of the 64 byte block....
    block....        Array::copyOf(bitLength,  bitLength.size)
    processFilledBuffer(_buffer, 0)
    }

    public func copyBitLength(): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(BITCOUNT_ARRAY_SIZE)
    for (i in 0..rv.size) {
        rv[i] = (byte)(_bitCount[i] & 0xff)
    }
    return rv
    }

    public func getByteLength(): Int64 {
    return BYTE_LENGTH
    }

    public func copy(): Memoable {
    return WhirlpoolDigest(this)
    }

}