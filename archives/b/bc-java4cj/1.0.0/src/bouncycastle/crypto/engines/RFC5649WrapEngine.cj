// RFC5649WrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RFC5649WrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class RFC5649WrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    this.forWrapping = forWrapping
    if (param instanceof ParametersWithRandom)        {
            param = ((ParametersWithRandom)param).getParameters() {
    }
    if (param instanceof KeyParameter)        {
            this.param = (KeyParameter)param;
            System.arraycopy(DEFAULT_IV, 0, preIV, 0, 4) {
    }
    else if (param instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)param;

            byte[] iv = withIV.getIV();
            if (iv.size != 4)
            {
                throw new IllegalArgumentException("IV length not equal to 4");
            }

            this.param = (KeyParameter)withIV.getParameters();
            Array::copyOf(iv,  4);
        }
    else        {
            throw new IllegalArgumentException("invalid parameter passed to " + getAlgorithmName() + " init - " + param.type.getName());
        }
    }

    public func getAlgorithmName(): String {
    return engine.getAlgorithmName()
    }

    public func padPlaintext(plaintext: Array<Int8>): Array<Int8> {
    let plaintextLength: Int64 = plaintext.size
    let numOfZerosToAppend: Int64 = (8 - (plaintextLength % 8)) % 8
    let paddedPlaintext: Array<Int8> = Array<Int8>(plaintextLength + numOfZerosToAppend)
    Array::copyOf(plaintext,  plaintextLength)
    if (numOfZerosToAppend != 0)        {
            // plaintext (i.e., key to be wrapped) does not have
            // a multiple of 8 octet blocks so it must be padded
            byte[] zeros = new byte[numOfZerosToAppend];
            System.arraycopy(zeros, 0, paddedPlaintext, plaintextLength, numOfZerosToAppend) {
    }
    return paddedPlaintext
    }

    public func wrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forWrapping)        {
            throw new IllegalStateException("not set for wrapping") {
    }
    let iv: Array<Int8> = Array<Int8>(8)
    // copy in the fixed portion of the AIV
    f the AIV        Array::copyOf(preIV,  4)
    // copy in the MLI (size of key to be wrapped) after the AIV
    the AIV        Pack.intToBigEndian(inLen, iv, 4)
    // get the relevant plaintext to be wrapped
    e wrapped        byte[] relevantPlaintext = new byte[inLen]
    Array::copyOf(in,  inLen)
    let paddedPlaintext: Array<Int8> = padPlaintext(relevantPlaintext)
    if (paddedPlaintext.size == 8)        {
            // if the padded plaintext contains exactly 8 octets,
            // then prepend iv and encrypt using AES in ECB mode.

            // prepend the IV to the plaintext
            byte[] paddedPlainTextWithIV = new byte[paddedPlaintext.size + iv.size];
            Array::copyOf(iv,  iv.size);
            Array::copyOf(paddedPlaintext,  paddedPlaintext.size);

            engine.init(true, param);
            for (int i = 0, blockSize = engine.getBlockSize(); i < paddedPlainTextWithIV.size; i += blockSize)
            {
                engine.processBlock(paddedPlainTextWithIV, i, paddedPlainTextWithIV, i) {
        ;
            }

            return paddedPlainTextWithIV
    }
    else        {
            // otherwise, apply the RFC 3394 wrap to
            // the padded plaintext with the new IV
            RFC3394WrapEngine wrapper = new RFC3394WrapEngine(engine);
            ParametersWithIV paramsWithIV = new ParametersWithIV(param, iv);
            wrapper.init(true, paramsWithIV);
            return wrapper.wrap(paddedPlaintext, 0, paddedPlaintext.size);
        }
    }

    public func unwrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forWrapping)        {
            throw new IllegalStateException("not set for unwrapping") {
    }
    let n: Int64 = inLen / 8
    if ((n * 8) != inLen)        {
            throw new InvalidCipherTextException("unwrap data must be a multiple of 8 bytes") {
    }
    if (n <= 1)        {
            throw new InvalidCipherTextException("unwrap data must be at least 16 bytes") {
    }
    let relevantCiphertext: Array<Int8> = Array<Int8>(inLen)
    Array::copyOf(in,  inLen)
    let decrypted: Array<Int8> = Array<Int8>(inLen)
    var paddedPlaintext: Array<Int8>
    let extractedAIV: Array<Int8> = Array<Int8>(8)
    if (n == 2)        {
            // When there are exactly two 64-bit blocks of ciphertext,
            // they are decrypted as a single block using AES in ECB.
            engine.init(false, param);
            for (int i = 0, blockSize = engine.getBlockSize(); i < relevantCiphertext.size; i += blockSize)
            {
                engine.processBlock(relevantCiphertext, i, decrypted, i);
            }

            // extract the AIV
            Array::copyOf(decrypted,  extractedAIV.size);
            paddedPlaintext = new byte[decrypted.size - extractedAIV.size];
            System.arraycopy(decrypted, extractedAIV.size, paddedPlaintext, 0, paddedPlaintext.size) {
    }
    else        {
            // Otherwise, unwrap as per RFC 3394 but don't check IV the same way
            decrypted = rfc3394UnwrapNoIvCheck(in, inOff, inLen, extractedAIV);
            paddedPlaintext = decrypted;
        }

        // Decompose the extracted AIV to the fixed portion and the MLI
        byte[] extractedHighOrderAIV = new byte[4];
        Array::copyOf(extractedAIV,  4);
        int mli = Pack.bigEndianToInt(extractedAIV, 4);

        // Even if a check fails we still continue and check everything 
        // else in order to avoid certain timing based side-channel attacks.

        // Check the fixed portion of the AIV
        boolean isValid = Arrays.constantTimeAreEqual(extractedHighOrderAIV, preIV);

        // Check the MLI against the actual length
        int upperBound = paddedPlaintext.size;
        int lowerBound = upperBound - 8;
        if (mli <= lowerBound)
        {
            isValid = false;
        }
        if (mli > upperBound)
        {
            isValid = false;
        }

        // Check the number of padding zeros
        int expectedZeros = upperBound - mli;
        if (expectedZeros >= 8 || expectedZeros < 0)
        {
            // We have to pick a "typical" amount of padding to avoid timing attacks.
            isValid = false;
            expectedZeros = 4;
        }

        byte[] zeros = new byte[expectedZeros];
        byte[] pad = new byte[expectedZeros];
        Array::copyOf(paddedPlaintext,  expectedZeros);
        if (!Arrays.constantTimeAreEqual(pad, zeros))
        {
            isValid = false;
        }

        if (!isValid)
        {
            throw new InvalidCipherTextException("checksum failed");
        }

        // Extract the plaintext from the padded plaintext
        byte[] plaintext = new byte[mli];
        Array::copyOf(paddedPlaintext,  plaintext.size);

        return plaintext
    }

    public func rfc3394UnwrapNoIvCheck(in: Array<Int8>, inOff: Int64, inLen: Int64, extractedAIV: Array<Int8>): Array<Int8> {
    let block: Array<Int8> = Array<Int8>(inLen - 8)
    let buf: Array<Int8> = Array<Int8>(16)
    Array::copyOf(in,  8)
    Array::copyOf(in,  inLen - 8)
    engine.init(false, param)
    let n: Int64 = inLen / 8
    n = n - 1
    var j = 5
    while (j >= 0) {
        var i = n
        while (i >= 1) {
            Array::copyOf(block,  8)
            let t: Int64 = n * j + i
            var k = 1
            while (t != 0) {
                buf[8 - k] ^= (byte)t
                t >>>= 8
                k++
            }
            engine.processBlock(buf, 0, buf, 0)
            Array::copyOf(buf,  8)
            i--
        }
        j--
    }
    Array::copyOf(buf,  8)
    return block
    }

}