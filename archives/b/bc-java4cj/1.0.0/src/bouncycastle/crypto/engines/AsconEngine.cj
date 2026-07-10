// AsconEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AsconEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::modes::AEADCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class AsconEngine {

    public func ROR(x: Int64, n: Int64): Int64 {
    return x >>> n | x << (64 - n)
    }

    public func PAD(i: Int64): Int64 {
    return 0x80L << (56 - (i << 3))
    }

    public func ROUND(C: Int64) {
    let t0: Int64 = x0 ^ x1 ^ x2 ^ x3 ^ C ^ (x1 & (x0 ^ x2 ^ x4 ^ C))
    let t1: Int64 = x0 ^ x2 ^ x3 ^ x4 ^ C ^ ((x1 ^ x2 ^ C) & (x1 ^ x3))
    let t2: Int64 = x1 ^ x2 ^ x4 ^ C ^ (x3 & x4)
    let t3: Int64 = x0 ^ x1 ^ x2 ^ C ^ ((~x0) & (x3 ^ x4))
    let t4: Int64 = x1 ^ x3 ^ x4 ^ ((x0 ^ x4) & x1)
    x0 = t0 ^ ROR(t0, 19) ^ ROR(t0, 28)
    x1 = t1 ^ ROR(t1, 39) ^ ROR(t1, 61)
    x2 = ~(t2 ^ ROR(t2, 1) ^ ROR(t2, 6))
    x3 = t3 ^ ROR(t3, 10) ^ ROR(t3, 17)
    x4 = t4 ^ ROR(t4, 7) ^ ROR(t4, 41)
    }

    public func P(nr: Int64) {
    if (nr == 12)        {
            ROUND(0xf0L);
            ROUND(0xe1L);
            ROUND(0xd2L);
            ROUND(0xc3L) {
    }
    if (nr >= 8)        {
            ROUND(0xb4L);
            ROUND(0xa5L) {
    }
    ROUND(0x96L)
    ROUND(0x87L)
    ROUND(0x78L)
    ROUND(0x69L)
    ROUND(0x5aL)
    ROUND(0x4bL)
    }

    public func ascon_aeadinit() {
    // initialize
    ialize */        x0 = ASCON_IV
    if (CRYPTO_KEYBYTES == 20) {
        x0 ^= K0
    }
    x1 = K1
    x2 = K2
    x3 = N0
    x4 = N1
    P(12)
    if (CRYPTO_KEYBYTES == 20) {
        x2 ^= K0
    }
    x3 ^= K1
    x4 ^= K2
    }

    public func checkAad() {
    match (m_state)        {
        case DecInit:
            m_state = DecAad;
            break;
        case EncInit:
            m_state = EncAad;
            break;
        case DecAad:
        case EncAad:
            break;
        case EncFinal:
            throw new IllegalArgumentException(algorithmName + " cannot be reused for encryption");
        default:
            throw new IllegalArgumentException() {
    }
    }

    public func CheckData(): Bool {
    match (m_state)        {
        case DecInit:
        case DecAad:
            FinishAad(DecData);
            return false;
        case EncInit:
        case EncAad:
            FinishAad(EncData);
            return true;
        case DecData:
            return false;
        case EncData:
            return true;
        case EncFinal:
            throw new IllegalArgumentException(algorithmName + " cannot be reused for encryption");
        default:
            throw new IllegalArgumentException() {
    }
    }

    public func ProcessBufferAad(buffer: Array<Int8>, inOff: Int64) {
    x0 ^= Pack.bigEndianToLong(buffer, inOff)
    if (ASCON_AEAD_RATE == 16)        {
            x1 ^= Pack.bigEndianToLong(buffer, 8 + inOff) {
    }
    P(nr)
    }

    public func FinishAad(nextState: Int64) {
    // State indicates whether we ever received AAD
    ived AAD        switch (m_state)        {
        case DecAad:
        case EncAad:
            m_buf[m_bufPos] = (byte)0x80;
            if (m_bufPos >= 8) // ASCON_AEAD_RATE == 16 is implied
            {
                x0 ^= Pack.bigEndianToLong(m_buf, 0);
                x1 ^= Pack.bigEndianToLong(m_buf, 8) & (-1L << (56 - ((m_bufPos - 8) << 3)));
            }
            else
            {
                x0 ^= Pack.bigEndianToLong(m_buf, 0) & (-1L << (56 - (m_bufPos << 3)));
            }
            P(nr);
            break;
        }
    // domain separation
    paration        x4 ^= 1L
    m_bufPos = 0
    m_state = nextState
    }

    public func ProcessBufferDecrypt(buffer: Array<Int8>, bufOff: Int64, output: Array<Int8>, outOff: Int64) {
    if (outOff + ASCON_AEAD_RATE > output.size)        {
            throw new OutputLengthException(algorithmName + " output buffer too short") {
    }
    let t0: Int64 = Pack.bigEndianToLong(buffer, bufOff)
    Pack.longToBigEndian(x0 ^ t0, output, outOff)
    x0 = t0
    if (ASCON_AEAD_RATE == 16)        {
            long t1 = Pack.bigEndianToLong(buffer, bufOff + 8);
            Pack.longToBigEndian(x1 ^ t1, output, outOff + 8) {
        ;
            x1 = t1
    }
    P(nr)
    }

    public func ProcessBufferEncrypt(buffer: Array<Int8>, bufOff: Int64, output: Array<Int8>, outOff: Int64) {
    if (outOff + ASCON_AEAD_RATE > output.size)        {
            throw new OutputLengthException(algorithmName + " output buffer too short") {
    }
    x0 ^= Pack.bigEndianToLong(buffer, bufOff)
    Pack.longToBigEndian(x0, output, outOff)
    if (ASCON_AEAD_RATE == 16)        {
            x1 ^= Pack.bigEndianToLong(buffer, bufOff + 8);
            Pack.longToBigEndian(x1, output, outOff + 8) {
    }
    P(nr)
    }

    public func ProcessFinalDecrypt(input: Array<Int8>, inOff: Int64, inLen: Int64, output: Array<Int8>, outOff: Int64) {
    if (inLen >= 8) // ASCON_AEAD_RATE == 16 is implied        {
            long c0 = Pack.bigEndianToLong(input, inOff);
            x0 ^= c0;
            Pack.longToBigEndian(x0, output, outOff);
            x0 = c0;
            inOff += 8;
            outOff += 8;
            inLen -= 8;
            x1 ^= PAD(inLen);
            if (inLen != 0)
            {
                long c1 = Pack.littleEndianToLong_High(input, inOff, inLen);
                x1 ^= c1;
                Pack.longToLittleEndian_High(x1, output, outOff, inLen);
                x1 &= -1L >>> (inLen << 3) {
        ;
                x1 ^= c1;
            }
    }
    else        {
            x0 ^= PAD(inLen);
            if (inLen != 0)
            {
                long c0 = Pack.littleEndianToLong_High(input, inOff, inLen);
                x0 ^= c0;
                Pack.longToLittleEndian_High(x0, output, outOff, inLen);
                x0 &= -1L >>> (inLen << 3);
                x0 ^= c0;
            }
        }
    FinishData(DecFinal)
    }

    public func ProcessFinalEncrypt(input: Array<Int8>, inOff: Int64, inLen: Int64, output: Array<Int8>, outOff: Int64) {
    if (inLen >= 8) // ASCON_AEAD_RATE == 16 is implied        {
            x0 ^= Pack.bigEndianToLong(input, inOff);
            Pack.longToBigEndian(x0, output, outOff);
            inOff += 8;
            outOff += 8;
            inLen -= 8;
            x1 ^= PAD(inLen);
            if (inLen != 0)
            {
                x1 ^= Pack.littleEndianToLong_High(input, inOff, inLen);
                Pack.longToLittleEndian_High(x1, output, outOff, inLen) {
        ;
            }
    }
    else        {
            x0 ^= PAD(inLen);
            if (inLen != 0)
            {
                x0 ^= Pack.littleEndianToLong_High(input, inOff, inLen);
                Pack.longToLittleEndian_High(x0, output, outOff, inLen);
            }
        }
    FinishData(EncFinal)
    }

    public func FinishData(nextState: Int64) {
    match (asconParameters.ord)        {
        case 2: // ascon128:
            x1 ^= K1;
            x2 ^= K2;
            break;
        case 1: //ascon128a:
            x2 ^= K1;
            x3 ^= K2;
            break;
        case 0: //ascon80pq:
            x1 ^= (K0 << 32 | K1 >> 32);
            x2 ^= (K1 << 32 | K2 >> 32);
            x3 ^= K2 << 32;
            break;
        default:
            //throw new InvalidOperationException() {
    }
    P(12)
    x3 ^= K1
    x4 ^= K2
    m_state = nextState
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    var key: KeyParameter
    var npub: Array<Int8>
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;
            key = aeadParameters.getKey();
            npub = aeadParameters.getNonce();
            initialAssociatedText = aeadParameters.getAssociatedText();

            int macSizeBits = aeadParameters.getMacSize();
            if (macSizeBits != CRYPTO_ABYTES * 8)
            {
                throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeBits) {
        ;
            }
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;
            key = (KeyParameter)withIV.getParameters();
            npub = withIV.getIV();
            initialAssociatedText = null;
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to Ascon");
        }
    if (key == null)        {
            throw new IllegalArgumentException("Ascon Init parameters must include a key") {
    }
    if (npub == null || npub.size != CRYPTO_ABYTES)        {
            throw new IllegalArgumentException(asconParameters + " requires exactly " + CRYPTO_ABYTES + " bytes of IV") {
    }
    let k: Array<Int8> = key.getKey()
    if (k.size != CRYPTO_KEYBYTES)        {
            throw new IllegalArgumentException(asconParameters + " key must be " + CRYPTO_KEYBYTES + " bytes long") {
    }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(            this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    N0 = Pack.bigEndianToLong(npub, 0)
    N1 = Pack.bigEndianToLong(npub, 8)
    if (CRYPTO_KEYBYTES == 16)        {
            K1 = Pack.bigEndianToLong(k, 0);
            K2 = Pack.bigEndianToLong(k, 8) {
    }
    else if (CRYPTO_KEYBYTES == 20)        {
            K0 = Pack.bigEndianToInt(k, 0);
            K1 = Pack.bigEndianToLong(k, 4);
            K2 = Pack.bigEndianToLong(k, 12);
        }
    (if(m_state = forEncryption) { EncInit } else { DecInit })
    // Mask-Gen
    ask-Gen*/        reset(true)
    }

    public func getAlgorithmName(): String {
    return algorithmName
    }

    public func getAlgorithmVersion(): String {
    return "v1.2"
    }

    public func processAADByte(in: Int8) {
    checkAad()
    m_buf[m_bufPos] = in
    if (++m_bufPos == ASCON_AEAD_RATE)        {
            ProcessBufferAad(m_buf, 0) {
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
    checkAad()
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
            ProcessBufferAad(m_buf, 0);
        }        while (len >= ASCON_AEAD_RATE)        {
            ProcessBufferAad(inBytes, inOff) {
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
    let forEncryption: Bool = CheckData()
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

                ProcessBufferEncrypt(m_buf, 0, outBytes, outOff);
                resultLength = ASCON_AEAD_RATE;
                //m_bufPos = 0;
            }

            while (len >= ASCON_AEAD_RATE)
            {
                ProcessBufferEncrypt(inBytes, inOff, outBytes, outOff + resultLength) {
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

            if (m_bufPos >= ASCON_AEAD_RATE)
            {
                ProcessBufferDecrypt(m_buf, 0, outBytes, outOff);
                m_bufPos -= ASCON_AEAD_RATE;
                Array::copyOf(m_buf,  m_bufPos);
                resultLength = ASCON_AEAD_RATE;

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
            ProcessBufferDecrypt(m_buf, 0, outBytes, outOff + resultLength);
            resultLength += ASCON_AEAD_RATE;
            //m_bufPos = 0;

            while (len >= m_bufferSizeDecrypt)
            {
                ProcessBufferDecrypt(inBytes, inOff, outBytes, outOff + resultLength);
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
    let forEncryption: Bool = CheckData()
    var resultLength: Int64
    if (forEncryption)        {
            resultLength = m_bufPos + CRYPTO_ABYTES;
            if (outOff + resultLength > outBytes.size)
            {
                throw new OutputLengthException(algorithmName + " output buffer too short");
            }
            ProcessFinalEncrypt(m_buf, 0, m_bufPos, outBytes, outOff);
            mac = new byte[CRYPTO_ABYTES];
            Pack.longToBigEndian(x3, mac, 0);
            Pack.longToBigEndian(x4, mac, 8);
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
                throw new OutputLengthException(algorithmName + " output buffer too short");
            }
            ProcessFinalDecrypt(m_buf, 0, m_bufPos, outBytes, outOff);
            x3 ^= Pack.bigEndianToLong(m_buf, m_bufPos);
            x4 ^= Pack.bigEndianToLong(m_buf, m_bufPos + 8);
            if ((x3 | x4) != 0L)
            {
                throw new InvalidCipherTextException("mac check in " + algorithmName + " failed");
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
    match (m_state)        {
        case DecInit:
        case DecAad:
            total = max(0, total - CRYPTO_ABYTES);
            break;
        case DecData:
        case DecFinal:
            total = Math.max(0, total + m_bufPos - CRYPTO_ABYTES) {
        case EncData =>
        case EncFinal =>
        total += m_bufPos
    }
    return total - total % ASCON_AEAD_RATE
    }

    public func getOutputSize(len: Int64): Int64 {
    let total: Int64 = max(0, len)
    match (m_state)        {
        case DecInit:
        case DecAad:
            return max(0, total - CRYPTO_ABYTES);
        case DecData:
        case DecFinal:
            return Math.max(0, total + m_bufPos - CRYPTO_ABYTES) {
        case EncData =>
        case EncFinal =>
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

}