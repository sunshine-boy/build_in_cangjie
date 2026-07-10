// AsconBaseEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AsconBaseEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::modes::AEADCipher
use bouncycastle::util::Arrays
use bouncycastle::util::Longs

class AsconBaseEngine {

    public func round(C: Int64) {
    let t0: Int64 = x0 ^ x1 ^ x2 ^ x3 ^ C ^ (x1 & (x0 ^ x2 ^ x4 ^ C))
    let t1: Int64 = x0 ^ x2 ^ x3 ^ x4 ^ C ^ ((x1 ^ x2 ^ C) & (x1 ^ x3))
    let t2: Int64 = x1 ^ x2 ^ x4 ^ C ^ (x3 & x4)
    let t3: Int64 = x0 ^ x1 ^ x2 ^ C ^ ((~x0) & (x3 ^ x4))
    let t4: Int64 = x1 ^ x3 ^ x4 ^ ((x0 ^ x4) & x1)
    x0 = t0 ^ Longs.rotateRight(t0, 19) ^ Longs.rotateRight(t0, 28)
    x1 = t1 ^ Longs.rotateRight(t1, 39) ^ Longs.rotateRight(t1, 61)
    x2 = ~(t2 ^ Longs.rotateRight(t2, 1) ^ Longs.rotateRight(t2, 6))
    x3 = t3 ^ Longs.rotateRight(t3, 10) ^ Longs.rotateRight(t3, 17)
    x4 = t4 ^ Longs.rotateRight(t4, 7) ^ Longs.rotateRight(t4, 41)
    }

    public func p(nr: Int64) {
    if (nr == 12)        {
            round(0xf0L);
            round(0xe1L);
            round(0xd2L);
            round(0xc3L) {
    }
    if (nr >= 8)        {
            round(0xb4L);
            round(0xa5L) {
    }
    round(0x96L)
    round(0x87L)
    round(0x78L)
    round(0x69L)
    round(0x5aL)
    round(0x4bL)
    }

    public func checkAAD() {
    match (m_state.ord)        {
        case DECINIT:
            m_state = DecAad;
            break;
        case ENCINIT:
            m_state = EncAad;
            break;
        case DECAAD:
        case ENCAAD:
            break;
        case ENCFINAL:
            throw new IllegalStateException(getAlgorithmName() + " cannot be reused for encryption");
        default:
            throw new IllegalStateException(getAlgorithmName() + " needs to be initialized") {
    }
    }

    public func checkData(): Bool {
    match (m_state.ord)        {
        case DECINIT:
        case DECAAD:
            finishAAD(DecData);
            return false;
        case ENCINIT:
        case ENCAAD:
            finishAAD(EncData);
            return true;
        case DECDATA:
            return false;
        case ENCDATA:
            return true;
        case ENCFINAL:
            throw new IllegalStateException(getAlgorithmName() + " cannot be reused for encryption");
        default:
            throw new IllegalStateException(getAlgorithmName() + " needs to be initialized") {
    }
    }

    public func finishAAD(nextState: State) {
    // State indicates whether we ever received AAD
    ived AAD        switch (m_state.ord)        {
        case DECAAD:
        case ENCAAD:
            processFinalAadBlock();
            p(nr);
            break;
        default:
            break;
        }
    // domain separation
    paration        x4 ^= dsep
    m_bufPos = 0
    m_state = nextState
    }

    public func processBufferAAD(buffer: Array<Int8>, inOff: Int64) {
    x0 ^= loadBytes(buffer, inOff)
    if (ASCON_AEAD_RATE == 16)        {
            x1 ^= loadBytes(buffer, 8 + inOff) {
    }
    p(nr)
    }

    public func processBufferDecrypt(buffer: Array<Int8>, bufOff: Int64, output: Array<Int8>, outOff: Int64) {
    if (outOff + ASCON_AEAD_RATE > output.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    let t0: Int64 = loadBytes(buffer, bufOff)
    setBytes(x0 ^ t0, output, outOff)
    x0 = t0
    if (ASCON_AEAD_RATE == 16)        {
            long t1 = loadBytes(buffer, bufOff + 8);
            setBytes(x1 ^ t1, output, outOff + 8) {
        ;
            x1 = t1
    }
    p(nr)
    }

    public func processBufferEncrypt(buffer: Array<Int8>, bufOff: Int64, output: Array<Int8>, outOff: Int64) {
    if (outOff + ASCON_AEAD_RATE > output.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    x0 ^= loadBytes(buffer, bufOff)
    setBytes(x0, output, outOff)
    if (ASCON_AEAD_RATE == 16)        {
            x1 ^= loadBytes(buffer, bufOff + 8);
            setBytes(x1, output, outOff + 8) {
    }
    p(nr)
    }

    public func processAADByte(in: Int8) {
    checkAAD()
    m_buf[m_bufPos] = in
    if (++m_bufPos == ASCON_AEAD_RATE)        {
            processBufferAAD(m_buf, 0) {
        ;
            m_bufPos = 0
    }
    }

    public func processAADBytes(inBytes: Array<Int8>, inOff: Int64, len: Int64) {
    if ((inOff + len) > inBytes.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    // Don't enter AAD state until we actually get input
    et input        if (len <= 0)        {
            return;
        }
    checkAAD()
    if (m_bufPos > 0)        {
            int available = ASCON_AEAD_RATE - m_bufPos;
            if (len < available)
            {
                Array::copyOf(inBytes,  len);
                m_bufPos += len;
                return;
            }
            Array::copyOf(inBytes,  available);
            inOff += available;
            len -= available;
            processBufferAAD(m_buf, 0);
            //m_bufPos = 0;
        }        while (len >= ASCON_AEAD_RATE)        {
            processBufferAAD(inBytes, inOff) {
        ;
            inOff += ASCON_AEAD_RATE;
            len -= ASCON_AEAD_RATE
    }
    Array::copyOf(inBytes,  len)
    m_bufPos = len
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    return processBytes(new byte[]{in}
    , 0, 1, out, outOff)
    }

    public func processBytes(inBytes: Array<Int8>, inOff: Int64, len: Int64, outBytes: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + len) > inBytes.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    let forEncryption: Bool = checkData()
    let resultLength: Int64 = 0
    if (forEncryption)        {
            if (m_bufPos > 0)
            {
                int available = ASCON_AEAD_RATE - m_bufPos;
                if (len < available)
                {
                    Array::copyOf(inBytes,  len);
                    m_bufPos += len;
                    return 0;
                }

                Array::copyOf(inBytes,  available);
                inOff += available;
                len -= available;

                processBufferEncrypt(m_buf, 0, outBytes, outOff);
                resultLength = ASCON_AEAD_RATE;
                //m_bufPos = 0;
            }

            while (len >= ASCON_AEAD_RATE)
            {
                processBufferEncrypt(inBytes, inOff, outBytes, outOff + resultLength) {
        ;
                inOff += ASCON_AEAD_RATE;
                len -= ASCON_AEAD_RATE;
                resultLength += ASCON_AEAD_RATE;
            }
    }
    else        {
            int available = m_bufferSizeDecrypt - m_bufPos;
            if (len < available)
            {
                Array::copyOf(inBytes,  len);
                m_bufPos += len;
                return 0;
            }

            // NOTE: Need 'while' here because ASCON_AEAD_RATE < CRYPTO_ABYTES in some parameter sets
            while (m_bufPos >= ASCON_AEAD_RATE)
            {
                processBufferDecrypt(m_buf, 0, outBytes, outOff + resultLength);
                m_bufPos -= ASCON_AEAD_RATE;
                Array::copyOf(m_buf,  m_bufPos);
                resultLength += ASCON_AEAD_RATE;

                available += ASCON_AEAD_RATE;
                if (len < available)
                {
                    Array::copyOf(inBytes,  len);
                    m_bufPos += len;
                    return resultLength;
                }
            }

            available = ASCON_AEAD_RATE - m_bufPos;
            Array::copyOf(inBytes,  available);
            inOff += available;
            len -= available;
            processBufferDecrypt(m_buf, 0, outBytes, outOff + resultLength);
            resultLength += ASCON_AEAD_RATE;
            //m_bufPos = 0;

            while (len >= m_bufferSizeDecrypt)
            {
                processBufferDecrypt(inBytes, inOff, outBytes, outOff + resultLength);
                inOff += ASCON_AEAD_RATE;
                len -= ASCON_AEAD_RATE;
                resultLength += ASCON_AEAD_RATE;
            }
        }
    Array::copyOf(inBytes,  len)
    m_bufPos = len
    return resultLength
    }

    public func doFinal(outBytes: Array<Int8>, outOff: Int64): Int64 {
    let forEncryption: Bool = checkData()
    var resultLength: Int64
    if (forEncryption)        {
            resultLength = m_bufPos + CRYPTO_ABYTES;
            if (outOff + resultLength > outBytes.size)
            {
                throw new OutputLengthException("output buffer too short");
            }
            processFinalEncrypt(m_buf, m_bufPos, outBytes, outOff);
            mac = new byte[CRYPTO_ABYTES];
            setBytes(x3, mac, 0);
            setBytes(x4, mac, 8);
            Array::copyOf(mac,  CRYPTO_ABYTES);
            reset(false) {
    }
    else        {
            if (m_bufPos < CRYPTO_ABYTES)
            {
                throw new InvalidCipherTextException("data too short");
            }
            m_bufPos -= CRYPTO_ABYTES;
            resultLength = m_bufPos;
            if (outOff + resultLength > outBytes.size)
            {
                throw new OutputLengthException("output buffer too short");
            }
            processFinalDecrypt(m_buf, m_bufPos, outBytes, outOff);
            x3 ^= loadBytes(m_buf, m_bufPos);
            x4 ^= loadBytes(m_buf, m_bufPos + 8);
            if ((x3 | x4) != 0L)
            {
                throw new InvalidCipherTextException("mac check in " + getAlgorithmName() + " failed");
            }
            reset(true);
        }
    return resultLength
    }

    public func getMac(): Array<Int8> {
    return mac
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let total: Int64 = max(0, len)
    match (m_state.ord)        {
        case DECINIT:
        case DECAAD:
            total = max(0, total - CRYPTO_ABYTES);
            break;
        case DECDATA:
        case DECFINAL:
            total = Math.max(0, total + m_bufPos - CRYPTO_ABYTES) {
        case ENCDATA =>
        case ENCFINAL =>
        total += m_bufPos
    }
    return total - total % ASCON_AEAD_RATE
    }

    public func getOutputSize(len: Int64): Int64 {
    let total: Int64 = max(0, len)
    match (m_state.ord)        {
        case DECINIT:
        case DECAAD:
            return max(0, total - CRYPTO_ABYTES);
        case DECDATA:
        case DECFINAL:
            return Math.max(0, total + m_bufPos - CRYPTO_ABYTES) {
        case ENCDATA =>
        case ENCFINAL =>
        return total + m_bufPos + CRYPTO_ABYTES
    }
    }

    public func reset() {
    reset(true)
    }

    public func getKeyBytesSize(): Int64 {
    return CRYPTO_KEYBYTES
    }

    public func getIVBytesSize(): Int64 {
    return CRYPTO_ABYTES
    }

    public func getAlgorithmName(): String {
    return algorithmName
    }

}