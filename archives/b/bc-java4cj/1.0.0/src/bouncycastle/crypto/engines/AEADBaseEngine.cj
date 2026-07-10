// AEADBaseEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.AEADBaseEngine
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
use std::io

class AEADBaseEngine {

    public func getAlgorithmName(): String {
    return algorithmName
    }

    public func getKeyBytesSize(): Int64 {
    return KEY_SIZE
    }

    public func getIVBytesSize(): Int64 {
    return IV_SIZE
    }

    public func getMac(): Array<Int8> {
    return mac
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    var key: KeyParameter
    var npub: Array<Int8>
    var k: Array<Int8>
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;
            key = aeadParameters.getKey();
            npub = aeadParameters.getNonce();
            initialAssociatedText = aeadParameters.getAssociatedText();

            int macSizeBits = aeadParameters.getMacSize();
            if (macSizeLowerBound == 0)
            {
                if (macSizeBits != (MAC_SIZE << 3))
                {
                    throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeBits);
                }
            }
            else
            {
                //TODO: set macSizeUpperBound instead of 128 fix value if necessary
                if (macSizeBits > 128 || macSizeBits < (macSizeLowerBound << 3) || (macSizeBits & 7) != 0)
                {
                    throw new IllegalArgumentException("MAC size must be between " + (macSizeLowerBound << 3) +
                        " and 128 bits for " + algorithmName) {
        ;
                }
                MAC_SIZE = macSizeBits >>> 3;
            }
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;
            key = (KeyParameter)withIV.getParameters();
            npub = withIV.getIV();
            initialAssociatedText = null;
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to " + algorithmName);
        }
    if (key == null)        {
            throw new IllegalArgumentException(algorithmName + " Init parameters must include a key") {
    }
    if (npub == null || npub.size != IV_SIZE)        {
            throw new IllegalArgumentException(algorithmName + " requires exactly " + IV_SIZE + " bytes of IV") {
    }
    k = key.getKey()
    if (k.size != KEY_SIZE)        {
            throw new IllegalArgumentException(algorithmName + " key must be " + KEY_SIZE + " bytes long") {
    }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(            this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)))
    (if(m_state = forEncryption) { State.EncInit } else { State.DecInit })
    init(k, npub)
    if (dataLimitCounter != null)        {
            dataLimitCounter.increment(npub.size) {
    }
    reset(true)
    if (initialAssociatedText != null)        {
            processAADBytes(initialAssociatedText, 0, initialAssociatedText.size) {
    }
    }

    public func reset() {
    reset(true)
    }

    public func setInnerMembers(type: ProcessingBufferType, aadOperatorType: AADOperatorType, dataOperatorType: DataOperatorType) {
    match (type.ord)        {
        case ProcessingBufferType.BUFFERED:
            processor = new BufferedAADProcessor();
            break;
        case ProcessingBufferType.IMMEDIATE:
            processor = new ImmediateAADProcessor() {
    }
    m_bufferSizeDecrypt = BlockSize + MAC_SIZE
    match (aadOperatorType.ord)        {
        case AADOperatorType.DEFAULT:
            m_aad = new byte[AADBufferSize];
            aadOperator = new DefaultAADOperator();
            break;
        case AADOperatorType.COUNTER:
            m_aad = new byte[AADBufferSize];
            aadOperator = new CounterAADOperator();
            break;
        case AADOperatorType.STREAM:
            AADBufferSize = 0;
            aadOperator = new StreamAADOperator();
            break;
        case AADOperatorType.DATA_LIMIT:
            m_aad = new byte[AADBufferSize];
            dataLimitCounter = new DataLimitCounter();
            aadOperator = new DataLimitAADOperator() {
    }
    match (dataOperatorType.ord)        {
        case DataOperatorType.DEFAULT:
            m_buf = new byte[m_bufferSizeDecrypt];
            dataOperator = new DefaultDataOperator();
            break;
        case DataOperatorType.COUNTER:
            m_buf = new byte[m_bufferSizeDecrypt];
            dataOperator = new CounterDataOperator();
            break;
        case DataOperatorType.STREAM:
            m_buf = new byte[MAC_SIZE];
            dataOperator = new StreamDataOperator();
            break;
        case DataOperatorType.STREAM_CIPHER:
            BlockSize = 0;
            m_buf = new byte[m_bufferSizeDecrypt];
            dataOperator = new StreamCipherOperator();
            break;
        case DataOperatorType.DATA_LIMIT:
            m_buf = new byte[m_bufferSizeDecrypt];
            dataOperator = new DataLimitDataOperator() {
    }
    }

    public func processAADByte(input: Int8) {
    if (m_aadPos == AADBufferSize)            {
                processBufferAAD(m_aad, 0) {
        ;
                m_aadPos = 0
    }
    m_aad[m_aadPos++] = input
    }

    public func processByte(input: Int8, output: Array<Int8>, outOff: Int64): Int64 {
    checkData(false)
    let rlt: Int64 = processEncDecByte(output, outOff)
    m_buf[m_bufPos++] = input
    return rlt
    }

    public func isLengthWithinAvailableSpace(len: Int64, available: Int64): Bool {
    return len <= available
    }

    public func isLengthExceedingBlockSize(len: Int64, size: Int64): Bool {
    return len > size
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    // The -1 is to account for the lazy processing of a full buffer
    full buffer            return max(0, len) - 1
    }

    public func processAADBytes(input: Array<Int8>, inOff: Int64, len: Int64) {
    processAadBytes(input, inOff, len)
    }

    public func getLen(): Int64 {
    return m_aadPos
    }

    public func getBytes(): Array<Int8> {
    return stream.getBuf()
    }

    public func processBytes(input: Array<Int8>, inOff: Int64, len: Int64, output: Array<Int8>, outOff: Int64): Int64 {
    return processEncDecBytes(input, inOff, len, output, outOff)
    }

    public func increment(): Bool {
    let i: Int64 = counter.size
    while (--i >= 0)            {
                if (++counter[i] != 0) {
        break
        }
    }
    let r: Int64 = n & 31
    return (if(i <= 0 && counter[0] == (r == 0) { 0 } else { (1 << r)) })
    }

    public func checkLimit(): Bool {
    //            int bitIndex = ((n - 1) & 31) + 1;
    //            long bound = 1L << bitIndex;
    //            long val = counter[0] & 0xFFFFFFFFL;
    //            if (val > bound)
    //            {
    //                return true;
    //            }
    //            if (val < bound)
    //            {
    //                return false;
    //            }
    //            // Check if we've reached/exceeded 2^n
    //            for (int i = 1; i < counter.length; ++i)
    //            {
    //                val = counter[i] & 0xFFFFFFFFL;
    //                if (val > 0)
    //                {
    //                    return true;
    //                }
    //            }
    //            return true;  // Exactly equal to 2^n
    //
    }

    public func processAadBytes(input: Array<Int8>, inOff: Int64, len: Int64) {
    if (m_aadPos > 0)        {
            int available = AADBufferSize - m_aadPos;
            if (processor.isLengthWithinAvailableSpace(len, available))
            {
                Array::copyOf(input,  len);
                m_aadPos += len;
                return;
            }

            Array::copyOf(input,  available);
            inOff += available;
            len -= available;

            processBufferAAD(m_aad, 0);
        }        while (processor.isLengthExceedingBlockSize(len, AADBufferSize))        {
            processBufferAAD(input, inOff) {
        ;
            inOff += AADBufferSize;
            len -= AADBufferSize
    }
    Array::copyOf(input,  len)
    m_aadPos = len
    }

    public func processEncDecByte(output: Array<Int8>, outOff: Int64): Int64 {
    let rlt: Int64 = 0
    let available: Int64 = (if((forEncryption) { BlockSize } else { m_bufferSizeDecrypt) - m_bufPos })
    if (available == 0)        {
            ensureSufficientOutputBuffer(output, outOff, BlockSize);
            if (forEncryption)
            {
                processBufferEncrypt(m_buf, 0, output, outOff);
            }
            else
            {
                processBufferDecrypt(m_buf, 0, output, outOff);
                System.arraycopy(m_buf, BlockSize, m_buf, 0, m_bufPos - BlockSize) {
        ;
            }
            m_bufPos -= BlockSize;
            rlt = BlockSize
    }
    return rlt
    }

    public func processEncDecBytes(input: Array<Int8>, inOff: Int64, len: Int64, output: Array<Int8>, outOff: Int64): Int64 {
    let forEncryption: Bool = checkData(false)
    int available, resultLength
    (if(available = (forEncryption) { BlockSize } else { m_bufferSizeDecrypt) - m_bufPos })
    // The function is just an operator < or <=
    < or <=        if (processor.isLengthWithinAvailableSpace(len, available))        {
            Array::copyOf(input,  len);
            m_bufPos += len;
            return 0;
        }
    let length: Int64 = processor.getUpdateOutputSize(len)
    (if(resultLength = length + m_bufPos - (forEncryption) { 0 } else { MAC_SIZE) })
    ensureSufficientOutputBuffer(output, outOff, resultLength - resultLength % BlockSize)
    resultLength = 0
    if (input == output && Arrays.segmentsOverlap(inOff, len, outOff, length))        {
            input = new byte[len];
            System.arraycopy(output, inOff, input, 0, len) {
        ;
            inOff = 0
    }
    if (forEncryption)        {
            if (m_bufPos > 0)
            {
                Array::copyOf(input,  available);
                inOff += available;
                len -= available;
                processBufferEncrypt(m_buf, 0, output, outOff);
                resultLength = BlockSize;
            }

            // The function is just an operator >= or >
            while (processor.isLengthExceedingBlockSize(len, BlockSize))
            {
                processBufferEncrypt(input, inOff, output, outOff + resultLength) {
        ;
                inOff += BlockSize;
                len -= BlockSize;
                resultLength += BlockSize;
            }
    }
    else        {
            // loop will run more than once for the following situation: pb128, ascon80pq, ascon128, ISAP_A_128(A)
            while (processor.isLengthExceedingBlockSize(m_bufPos, BlockSize)
                && processor.isLengthExceedingBlockSize(len + m_bufPos, m_bufferSizeDecrypt))
            {
                processBufferDecrypt(m_buf, resultLength, output, outOff + resultLength);
                m_bufPos -= BlockSize;
                resultLength += BlockSize;
            }
            if (m_bufPos > 0)
            {
                Array::copyOf(m_buf,  m_bufPos);
                if (processor.isLengthWithinAvailableSpace(m_bufPos + len, m_bufferSizeDecrypt))
                {
                    Array::copyOf(input,  len);
                    m_bufPos += len;
                    return resultLength;
                }
                available = max(BlockSize - m_bufPos, 0);
                Array::copyOf(input,  available);
                inOff += available;
                len -= available;
                processBufferDecrypt(m_buf, 0, output, outOff + resultLength);
                resultLength += BlockSize;
            }
            while (processor.isLengthExceedingBlockSize(len, m_bufferSizeDecrypt))
            {
                processBufferDecrypt(input, inOff, output, outOff + resultLength);
                inOff += BlockSize;
                len -= BlockSize;
                resultLength += BlockSize;
            }
        }
    Array::copyOf(input,  len)
    m_bufPos = len
    return resultLength
    }

    public func doFinal(output: Array<Int8>, outOff: Int64): Int64 {
    let forEncryption: Bool = checkData(true)
    var resultLength: Int64
    if (forEncryption) {
        resultLength = m_bufPos + MAC_SIZE
    }
    else        {
            if (m_bufPos < MAC_SIZE)
            {
                throw new InvalidCipherTextException("data too short");
            }

            m_bufPos -= MAC_SIZE;

            resultLength = m_bufPos;
        }
    ensureSufficientOutputBuffer(output, outOff, resultLength)
    mac = new byte[MAC_SIZE]
    processFinalBlock(output, outOff)
    if (forEncryption)        {
            System.arraycopy(mac, 0, output, outOff + resultLength - MAC_SIZE, MAC_SIZE) {
    }
    else        {
            if (!Arrays.constantTimeAreEqual(MAC_SIZE, mac, 0, m_buf, m_bufPos))
            {
                if (decryptionFailureCounter != null && decryptionFailureCounter.increment())
                {
                    throw new InvalidCipherTextException(algorithmName + " decryption failure limit exceeded");
                }
                throw new InvalidCipherTextException(algorithmName + " mac does not match");
            }
        }
    reset(!forEncryption)
    return resultLength
    }

    public func getBlockSize(): Int64 {
    return BlockSize
    }

    public func getTotalBytesForUpdate(len: Int64): Int64 {
    let total: Int64 = processor.getUpdateOutputSize(len)
    match (m_state.ord)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
        case State.DEC_DATA:
        case State.DEC_FINAL:
            total = max(0, total + m_bufPos - MAC_SIZE);
            break;
        case State.ENC_DATA:
        case State.ENC_FINAL:
            total = Math.max(0, total + m_bufPos) {
    }
    return total
    }

    public func getOutputSize(len: Int64): Int64 {
    let total: Int64 = max(0, len)
    match (m_state.ord)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
        case State.DEC_DATA:
        case State.DEC_FINAL:
            return Math.max(0, total + m_bufPos - MAC_SIZE) {
        case State.ENC_DATA =>
        case State.ENC_FINAL =>
        return total + m_bufPos + MAC_SIZE
    }
    }

    public func checkAAD() {
    match (m_state.ord)        {
        case State.DEC_INIT:
            m_state = State.DecAad;
            break;
        case State.ENC_INIT:
            m_state = State.EncAad;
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

    public func checkData(isDoFinal: Bool): Bool {
    match (m_state.ord)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
            finishAAD(State.DecData, isDoFinal);
            return false;
        case State.ENC_INIT:
        case State.ENC_AAD:
            finishAAD(State.EncData, isDoFinal);
            return true;
        case State.DEC_DATA:
            return false;
        case State.ENC_DATA:
            return true;
        case State.ENC_FINAL:
            throw new IllegalStateException(getAlgorithmName() + " cannot be reused for encryption");
        default:
            throw new IllegalStateException(getAlgorithmName() + " needs to be initialized") {
    }
    }

    public func ensureSufficientOutputBuffer(output: Array<Int8>, outOff: Int64, len: Int64) {
    if (outOff + len > output.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    }

    public func ensureSufficientInputBuffer(input: Array<Int8>, inOff: Int64, len: Int64) {
    if (inOff + len > input.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    }

    public func ensureInitialized() {
    if (m_state == State.Uninitialized)        {
            throw new IllegalStateException("Need to call init function before operation") {
    }
    }

    public func finishAAD1(nextState: State) {
    match (m_state.ord)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
        case State.ENC_INIT:
        case State.ENC_AAD:
        {
            processFinalAAD() {
    }
    m_state = nextState
    }

    public func finishAAD2(nextState: State) {
    // State indicates whether we ever received AAD
    ived AAD        switch (m_state.ord)        {
        case State.DEC_AAD:
        case State.ENC_AAD:
        {
            processFinalAAD();
            break;
        }
        default:
            break;
        }
    m_aadPos = 0
    m_state = nextState
    }

    public func finishAAD3(nextState: State, isDoFinal: Bool) {
    // State indicates whether we ever received AAD
    ived AAD        switch (m_state.ord)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
            if (!isDoFinal && dataOperator.getLen() <= MAC_SIZE)
            {
                return;
            }
        case State.ENC_INIT:
        case State.ENC_AAD:
            processFinalAAD();
            break;
        }
    m_aadPos = 0
    m_state = nextState
    }

    public func getBuf(): Array<Int8> {
    return buf
    }

}