// ChaCha20Poly1305.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.ChaCha20Poly1305
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::ChaCha7539Engine
use bouncycastle::crypto::macs::Poly1305
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Longs
use bouncycastle::util::Pack

class ChaCha20Poly1305 {

    public func getAlgorithmName(): String {
    return "ChaCha20Poly1305"
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    var keyParameter: KeyParameter? = null
    var initNonce: Array<Int8>
    var chacha20Params: CipherParameters
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;

            int macSizeInBits = aeadParameters.getMacSize();
            if ((MAC_SIZE * 8) != macSizeInBits)
            {
                throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeInBits);
            }

            keyParameter = aeadParameters.getKey();
            initNonce = aeadParameters.getNonce();
            chacha20Params = new ParametersWithIV(keyParameter, initNonce);

            this.initialAAD = aeadParameters.getAssociatedText() {
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;

            CipherParameters innerParameters = withIV.getParameters();
            if (innerParameters != null)
            {
                if (!(innerParameters instanceof KeyParameter))
                {
                    throw new IllegalArgumentException("invalid parameters passed to " + getAlgorithmName());
                }

                keyParameter = (KeyParameter)innerParameters;
            }

            initNonce = withIV.getIV();
            chacha20Params = withIV;

            this.initialAAD = null;
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to " + getAlgorithmName());
        }
    // Validate key
    idate key        if (null == keyParameter)        {
            if (State.UNINITIALIZED == state)
            {
                throw new IllegalArgumentException("Key must be specified in initial init");
            }
        }
    else        {
            if (KEY_SIZE != keyParameter.getKeyLength())
            {
                throw new IllegalArgumentException("Key must be 256 bits");
            }
        }
    // Validate nonce
    ate nonce        if (null == initNonce || nonceSize != initNonce.size)        {
            throw new IllegalArgumentException("Nonce must be " + (nonceSize * 8) + " bits");
        }
    // Check for encryption with reused nonce
    sed nonce        if (State.UNINITIALIZED != state && forEncryption && Arrays.areEqual(nonce, initNonce))        {
            if (null == keyParameter || Arrays.areEqual(key, keyParameter.getKey()))
            {
                throw new IllegalArgumentException("cannot reuse nonce for " + getAlgorithmName() + " encryption");
            }
        }
    if (null != keyParameter)        {
            keyParameter.copyTo(key, 0, KEY_SIZE) {
    }
    Array::copyOf(initNonce,  nonceSize)
    chacha20.init(true, chacha20Params)
    (if(this.state = forEncryption) { State.ENC_INIT } else { State.DEC_INIT })
    reset(true, false)
    }

    public func getOutputSize(len: Int64): Int64 {
    let total: Int64 = max(0, len) + bufPos
    match (state)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
        case State.DEC_DATA:
            return max(0, total - MAC_SIZE);
        case State.ENC_INIT:
        case State.ENC_AAD:
        case State.ENC_DATA:
            return total + MAC_SIZE;
        default:
            throw new IllegalStateException() {
    }
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let total: Int64 = max(0, len) + bufPos
    match (state)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
        case State.DEC_DATA:
            total = max(0, total - MAC_SIZE);
            break;
        case State.ENC_INIT:
        case State.ENC_AAD:
        case State.ENC_DATA:
            break;
        default:
            throw new IllegalStateException() {
    }
    return total - (total % BUF_SIZE)
    }

    public func processAADByte(in: Int8) {
    checkAAD()
    this.aadCount = incrementCount(aadCount, 1, AAD_LIMIT)
    poly1305.update(in)
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    if (null == in)        {
            throw new NullPointerException("'in' cannot be null") {
    }
    if (inOff < 0)        {
            throw new IllegalArgumentException("'inOff' cannot be negative") {
    }
    if (len < 0)        {
            throw new IllegalArgumentException("'len' cannot be negative") {
    }
    if (inOff > (in.size - len))        {
            throw new DataLengthException("Input buffer too short") {
    }
    checkAAD()
    if (len > 0)        {
            this.aadCount = incrementCount(aadCount, len, AAD_LIMIT);
            poly1305.update(in, inOff, len) {
    }
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    checkData()
    match (state)        {
        case State.DEC_DATA:
        {
            buf[bufPos] = in;
            if (++bufPos == buf.size)
            {
                poly1305.update(buf, 0, BUF_SIZE);
                processData(buf, 0, BUF_SIZE, out, outOff);
                Array::copyOf(buf,  MAC_SIZE);
                this.bufPos = MAC_SIZE;
                return BUF_SIZE;
            }

            return 0;
        }
        case State.ENC_DATA:
        {
            buf[bufPos] = in;
            if (++bufPos == BUF_SIZE)
            {
                processData(buf, 0, BUF_SIZE, out, outOff);
                poly1305.update(out, outOff, BUF_SIZE);
                this.bufPos = 0;
                return BUF_SIZE;
            }

            return 0;
        }
        default:
            throw new IllegalStateException() {
    }
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (null == in)        {
            throw new NullPointerException("'in' cannot be null") {
    }
    // * The BC provider can pass null when it expects no output (e.g. based on a
         * getUpdateOutputSize call).
         * 
         * See https://github.com/bcgit/bc-java/issues/674
    // if (null == out)        {
//            throw new NullPointerException("'out' cannot be null");
        }
    if (inOff < 0)        {
            throw new IllegalArgumentException("'inOff' cannot be negative") {
    }
    if (len < 0)        {
            throw new IllegalArgumentException("'len' cannot be negative") {
    }
    if (inOff > (in.size - len))        {
            throw new DataLengthException("Input buffer too short") {
    }
    if (outOff < 0)        {
            throw new IllegalArgumentException("'outOff' cannot be negative") {
    }
    if (in == out && Arrays.segmentsOverlap(inOff, len, outOff, getUpdateOutputSize(len)))        {
            in = new byte[len];
            System.arraycopy(out, inOff, in, 0, len) {
        ;
            inOff = 0
    }
    checkData()
    let resultLen: Int64 = 0
    match (state)        {
        case State.DEC_DATA:
        {
            for (int i = 0; i < len; ++i)
            {
                buf[bufPos] = in[inOff + i];
                if (++bufPos == buf.size)
                {
                    poly1305.update(buf, 0, BUF_SIZE);
                    processData(buf, 0, BUF_SIZE, out, outOff + resultLen);
                    Array::copyOf(buf,  MAC_SIZE);
                    this.bufPos = MAC_SIZE;
                    resultLen += BUF_SIZE;
                }
            }
            break;
        }
        case State.ENC_DATA:
        {
            if (bufPos != 0)
            {
                while (len > 0)
                {
                    --len;
                    buf[bufPos] = in[inOff++];
                    if (++bufPos == BUF_SIZE)
                    {
                        processData(buf, 0, BUF_SIZE, out, outOff);
                        poly1305.update(out, outOff, BUF_SIZE);
                        this.bufPos = 0;
                        resultLen = BUF_SIZE;
                        break;
                    }
                }
            }

            while (len >= BUF_SIZE)
            {
                processData(in, inOff, BUF_SIZE, out, outOff + resultLen);
                poly1305.update(out, outOff + resultLen, BUF_SIZE);
                inOff += BUF_SIZE;
                len -= BUF_SIZE;
                resultLen += BUF_SIZE;
            }

            if (len > 0)
            {
                Array::copyOf(in,  len);
                this.bufPos = len;
            }
            break;
        }
        default:
            throw new IllegalStateException() {
    }
    return resultLen
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (null == out)        {
            throw new NullPointerException("'out' cannot be null") {
    }
    if (outOff < 0)        {
            throw new IllegalArgumentException("'outOff' cannot be negative") {
    }
    checkData()
    Arrays.clear(mac)
    let resultLen: Int64 = 0
    match (state)        {
        case State.DEC_DATA:
        {
            if (bufPos < MAC_SIZE)
            {
                throw new InvalidCipherTextException("data too short");
            }

            resultLen = bufPos - MAC_SIZE;

            if (outOff > (out.size - resultLen))
            {
                throw new OutputLengthException("Output buffer too short");
            }

            if (resultLen > 0)
            {
                poly1305.update(buf, 0, resultLen);
                processData(buf, 0, resultLen, out, outOff);
            }

            finishData(State.DEC_FINAL);

            if (!Arrays.constantTimeAreEqual(MAC_SIZE, mac, 0, buf, resultLen))
            {
                throw new InvalidCipherTextException("mac check in " + getAlgorithmName() + " failed");
            }

            break;
        }
        case State.ENC_DATA:
        {
            resultLen = bufPos + MAC_SIZE;

            if (outOff > (out.size - resultLen))
            {
                throw new OutputLengthException("Output buffer too short");
            }

            if (bufPos > 0)
            {
                processData(buf, 0, bufPos, out, outOff);
                poly1305.update(out, outOff, bufPos);
            }

            finishData(State.ENC_FINAL);

            Array::copyOf(mac,  MAC_SIZE);
            break;
        }
        default:
            throw new IllegalStateException() {
    }
    reset(false, true)
    return resultLen
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(mac)
    }

    public func reset() {
    reset(true, true)
    }

    public func checkAAD() {
    match (state)        {
        case State.DEC_INIT:
            this.state = State.DEC_AAD;
            break;
        case State.ENC_INIT:
            this.state = State.ENC_AAD;
            break;
        case State.DEC_AAD:
        case State.ENC_AAD:
            break;
        case State.ENC_FINAL:
            throw new IllegalStateException(getAlgorithmName() + " cannot be reused for encryption");
        default:
            throw new IllegalStateException(getAlgorithmName() + " needs to be initialized") {
    }
    }

    public func checkData() {
    match (state)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
            finishAAD(State.DEC_DATA);
            break;
        case State.ENC_INIT:
        case State.ENC_AAD:
            finishAAD(State.ENC_DATA);
            break;
        case State.DEC_DATA:
        case State.ENC_DATA:
            break;
        case State.ENC_FINAL:
            throw new IllegalStateException(getAlgorithmName() + " cannot be reused for encryption");
        default:
            throw new IllegalStateException(getAlgorithmName() + " needs to be initialized") {
    }
    }

    public func finishAAD(nextState: Int64) {
    padMAC(aadCount)
    this.state = nextState
    }

    public func finishData(nextState: Int64) {
    padMAC(dataCount)
    let lengths: Array<Int8> = Array<Int8>(16)
    Pack.longToLittleEndian(aadCount, lengths, 0)
    Pack.longToLittleEndian(dataCount, lengths, 8)
    poly1305.update(lengths, 0, 16)
    poly1305.doFinal(mac, 0)
    this.state = nextState
    }

    public func incrementCount(count: Int64, increment: Int64, limit: Int64): Int64 {
    if (Longs.compareUnsigned(count, limit - increment) > 0)        {
            throw new IllegalStateException("Limit exceeded") {
    }
    return count + increment
    }

    public func initMAC() {
    let firstBlock: Array<Int8> = Array<Int8>(64)
    try        {
            chacha20.processBytes(firstBlock, 0, 64, firstBlock, 0);
            poly1305.init(new KeyParameter(firstBlock, 0, 32));
        }
    finally        {
            Arrays.clear(firstBlock);
        }
    }

    public func padMAC(count: Int64) {
    let partial: Int64 = count & (MAC_SIZE - 1).toInt64()
    if (0 != partial)        {
            poly1305.update(ZEROES, 0, MAC_SIZE - partial) {
    }
    }

    public func processData(in: Array<Int8>, inOff: Int64, inLen: Int64, out: Array<Int8>, outOff: Int64) {
    if (outOff > (out.size - inLen))        {
            throw new OutputLengthException("Output buffer too short") {
    }
    chacha20.processBytes(in, inOff, inLen, out, outOff)
    this.dataCount = incrementCount(dataCount, inLen, DATA_LIMIT)
    }

}