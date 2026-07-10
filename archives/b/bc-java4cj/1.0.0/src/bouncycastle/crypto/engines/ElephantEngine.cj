// ElephantEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ElephantEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Bytes
use std::collection

class ElephantEngine {

    public func permutation(state: Array<Int8>) {
    let IV: Int8 = lfsrIV
    let tmp: Array<Int8> = Array<Int8>(nSBox)
    for (i in 0..nRounds) {
        // Add counter values
        state[0] ^= IV
        state[nSBox - 1] ^= (byte)(((IV & 0x01) << 7) | ((IV & 0x02) << 5) | ((IV & 0x04) << 3) | ((IV & 0x08)                    << 1) | ((IV & 0x10) >>> 1) | ((IV & 0x20) >>> 3) | ((IV & 0x40) >>> 5) | ((IV & 0x80) >>> 7))
        IV = (byte)(((IV << 1) | (((0x40 & IV) >>> 6) ^ ((0x20 & IV) >>> 5))) & 0x7f)
        // sBoxLayer layer
        BoxLayer layer */                for (int j = 0; j < nSBox; j++)                {
                    state[j] = sBoxLayer[(state[j] & 0xFF)];
                }
        // pLayer
        // pLayer
        var PermutedBitNo: Int64
        tmp.fill((byte)0)
        for (j in 0..nSBox) {
            for (k in 0..8) {
                PermutedBitNo = (j << 3) + k
                if (PermutedBitNo != nBits - 1)                        {
                            PermutedBitNo = ((PermutedBitNo * nBits) >> 2) % (nBits - 1) {
                }
                tmp[PermutedBitNo >>> 3] ^= (((state[j] & 0xFF) >>> k) & 0x1) << (PermutedBitNo & 7)
            }
        }
        Array::copyOf(tmp,  nSBox)
    }
    }

    public func lfsr_step() {
    next_mask[BlockSize - 1] = (byte)((((current_mask[0] & 0xFF) << 3) | ((current_mask[0] & 0xFF) >>> 5)) ^                ((current_mask[3] & 0xFF) << 7) ^ ((current_mask[13] & 0xFF) >>> 7))
    }

    public func KeccakP200Round(state: Array<Int8>, indexRound: Int64) {
    int x, y
    let tempA: Array<Int8> = Array<Int8>(25)
    //theta
    //theta
    while (x < 5) {
        while (y < 5) {
            tempA[x] ^= state[index(x, y)]
            y++
        }
        x++
    }
    while (x < 5) {
        tempA[x + 5] = (byte)(Bytes.rotateLeft(tempA[(x + 1) % 5], 1) ^ tempA[(x + 4) % 5])
        x++
    }
    while (x < 5) {
        while (y < 5) {
            state[index(x, y)] ^= tempA[x + 5]
            y++
        }
        x++
    }
    //rho
    //rho
    while (x < 5) {
        while (y < 5) {
            tempA[index(x, y)] = Bytes.rotateLeft(state[index(x, y)], KeccakRhoOffsets[index(x, y)])
            y++
        }
        x++
    }
    //pi
    //pi
    while (x < 5) {
        while (y < 5) {
            state[index(y, (2 * x + 3 * y) % 5)] = tempA[index(x, y)]
            y++
        }
        x++
    }
    //chi
    //chi
    while (y < 5) {
        while (x < 5) {
            tempA[x] = (byte)(state[index(x, y)] ^ ((~state[index((x + 1) % 5, y)]) & state[index((x + 2) % 5, y)]))
            x++
        }
        while (x < 5) {
            state[index(x, y)] = tempA[x]
            x++
        }
        y++
    }
    //iota
    //iota
    state[0] ^= KeccakRoundConstants[indexRound]
    //index(0,0)
    }

    public func index(x: Int64, y: Int64): Int64 {
    return x + y * 5
    }

    public func rotl(b: Int8): Int8 {
    return ((b << 1) | ((b & 0xFF) >>> 7)).toInt8()
    }

    public func init(k: Array<Int8>, iv: Array<Int8>) {
    npub = iv
    // Storage for the expanded key L
    ed key L        expanded_key = new byte[BlockSize]
    Array::copyOf(k,  KEY_SIZE)
    instance.permutation(expanded_key)
    }

    public func processBufferEncrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    processBuffer(input, inOff, output, outOff, State.EncData)
    Array::copyOf(output,  BlockSize)
    }

    public func processBuffer(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64, encData: State) {
    if (m_state == State.DecInit || m_state == State.EncInit)        {
            processFinalAAD() {
    }
    // Compute mask for the next message
    message        lfsr_step()
    // Compute ciphertext block
    ext block        computeCipherBlock(input, inOff, BlockSize, output, outOff)
    if (nb_its > 0)        {
            // enough ciphertext
            Array::copyOf(previous_outputMessage,  BlockSize);
            absorbCiphertext() {
    }
    // If there is any AD left, compute tag for AD block
    AD block        if (m_state != encData)        {
            absorbAAD();
        }
    // Cyclically shift the mask buffers
    // Value of next_mask will be computed in the next iteration
    buffersteration        swapMasks()
    nb_its++
    }

    public func processBufferDecrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    processBuffer(input, inOff, output, outOff, State.DecData)
    Array::copyOf(input,  BlockSize)
    }

    public func computeCipherBlock(input: Array<Int8>, inOff: Int64, blockSize: Int64, output: Array<Int8>, outOff: Int64) {
    Array::copyOf(npub,  IV_SIZE)
    buffer.fill(IV_SIZE, BlockSize, (byte)0)
    xorTo(BlockSize, current_mask, next_mask, buffer)
    instance.permutation(buffer)
    xorTo(BlockSize, current_mask, next_mask, buffer)
    Bytes.xorTo(blockSize, input, inOff, buffer)
    Array::copyOf(buffer,  blockSize)
    }

    public func swapMasks() {
    let temp: Array<Int8> = previous_mask
    previous_mask = current_mask
    current_mask = next_mask
    next_mask = temp
    }

    public func absorbAAD() {
    processAADBytes(buffer)
    Bytes.xorTo(BlockSize, next_mask, buffer)
    instance.permutation(buffer)
    Bytes.xorTo(BlockSize, next_mask, buffer)
    Bytes.xorTo(BlockSize, buffer, tag_buffer)
    }

    public func absorbCiphertext() {
    xorTo(BlockSize, previous_mask, next_mask, buffer)
    instance.permutation(buffer)
    xorTo(BlockSize, previous_mask, next_mask, buffer)
    Bytes.xorTo(BlockSize, buffer, tag_buffer)
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    let mlen: Int64 = (if(dataOperator.getLen() - (forEncryption) { 0 } else { MAC_SIZE) })
    processFinalAAD()
    let nblocks_c: Int64 = 1 + mlen / BlockSize
    let nblocks_m: Int64 = (if((mlen % BlockSize) != 0) { nblocks_c } else { nblocks_c - 1 })
    let nblocks_ad: Int64 = 1 + (IV_SIZE + adlen) / BlockSize
    let nb_it: Int64 = max(nblocks_c + 1, nblocks_ad - 1)
    processBytes(m_buf, output, outOff, nb_it, nblocks_m, nblocks_c, mlen, nblocks_ad)
    Bytes.xorTo(BlockSize, expanded_key, tag_buffer)
    instance.permutation(tag_buffer)
    Bytes.xorTo(BlockSize, expanded_key, tag_buffer)
    Array::copyOf(tag_buffer,  MAC_SIZE)
    }

    public func processBufferAAD(input: Array<Int8>, inOff: Int64) {
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    match (m_state.ord)        {
        case State.UNINITIALIZED:
            throw new IllegalArgumentException(algorithmName + " needs call init function before getUpdateOutputSize");
        case State.DEC_FINAL:
        case State.ENC_FINAL:
            return 0;
        case State.ENC_AAD:
        case State.ENC_DATA:
        case State.ENC_INIT:
        {
            int total = m_bufPos + len;
            return total - total % BlockSize;
        }
        case State.DEC_AAD:
        case State.DEC_DATA:
        case State.DEC_INIT:
        {
            int total = Math.max(0, m_bufPos + len - MAC_SIZE) {
    }
    return max(0, len + m_bufPos - MAC_SIZE)
    }

    public func getOutputSize(len: Int64): Int64 {
    match (m_state.ord)        {
        case State.UNINITIALIZED:
            throw new IllegalArgumentException(algorithmName + " needs call init function before getUpdateOutputSize") {
        case State.DEC_FINAL =>
        case State.ENC_FINAL =>
        return 0
        case State.ENC_AAD =>
        case State.ENC_DATA =>
        case State.ENC_INIT =>
        return len + m_bufPos + MAC_SIZE
    }
    return max(0, len + m_bufPos - MAC_SIZE)
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD2(nextState)
    }

    public func processFinalAAD() {
    if (adOff == -1)        {
            ad = ((StreamAADOperator)aadOperator).getBytes();
            adOff = 0;
            adlen = aadOperator.getLen();
            aadOperator.reset() {
    }
    match (m_state.ord)        {
        case State.ENC_INIT:
        case State.DEC_INIT:
            processAADBytes(tag_buffer) {
    }
    }

    public func reset(clearMac: Bool) {
    super.reset(clearMac)
    tag_buffer.fill((byte)0)
    previous_outputMessage.fill((byte)0)
    nb_its = 0
    adOff = -1
    }

    public func checkAAD() {
    match (m_state.ord)        {
        case State.DEC_DATA:
            throw new IllegalArgumentException(algorithmName + " cannot process AAD when the length of the plaintext to be processed exceeds the a block size");
        case State.ENC_DATA:
            throw new IllegalArgumentException(algorithmName + " cannot process AAD when the length of the ciphertext to be processed exceeds the a block size");
        case State.ENC_FINAL:
            throw new IllegalArgumentException(algorithmName + " cannot be reused for encryption") {
    }
    }

    public func checkData(isDofinal: Bool): Bool {
    match (m_state.ord)        {
        case State.DEC_INIT:
        case State.DEC_AAD:
        case State.DEC_DATA:
            return false;
        case State.ENC_INIT:
        case State.ENC_AAD:
        case State.ENC_DATA:
            return true;
        case State.ENC_FINAL:
            throw new IllegalStateException(getAlgorithmName() + " cannot be reused for encryption");
        default:
            throw new IllegalStateException(getAlgorithmName() + " needs to be initialized") {
    }
    }

    public func processAADBytes(output: Array<Int8>) {
    let len: Int64 = 0
    match (m_state.ord)        {
        case State.DEC_INIT:
            Array::copyOf(expanded_key,  BlockSize);
            Array::copyOf(npub,  IV_SIZE);
            len += IV_SIZE;
            m_state = State.DecAad;
            break;
        case State.ENC_INIT:
            Array::copyOf(expanded_key,  BlockSize);
            Array::copyOf(npub,  IV_SIZE);
            len += IV_SIZE;
            m_state = State.EncAad;
            break;
        case State.DEC_AAD:
        case State.ENC_AAD:
            // If adlen is divisible by BLOCK_SIZE, add an additional padding block
            if (adOff == adlen)
            {
                output.fill(0, BlockSize, (byte)0) {
    }
    let r_outlen: Int64 = BlockSize - len
    let r_adlen: Int64 = adlen - adOff
    // Fill with associated data if available
    vailable        if (r_outlen <= r_adlen)        { // enough AD
            Array::copyOf(ad,  r_outlen);
            adOff += r_outlen;
        }
    else        { // not enough AD, need to pad
            if (r_adlen > 0) // ad might be nullptr
            {
                Array::copyOf(ad,  r_adlen);
                adOff += r_adlen;
            }
            output.fill(len + r_adlen, len + r_outlen, (byte)0);
            output[len + r_adlen] = 0x01;
            switch (m_state.ord)
            {
            case State.DEC_AAD:
                m_state = State.DecData;
                break;
            case State.ENC_AAD:
                m_state = State.EncData;
                break;
            }
        }
    }

    public func processBytes(m: Array<Int8>, output: Array<Int8>, outOff: Int64, nb_it: Int64, nblocks_m: Int64, nblocks_c: Int64, mlen: Int64, nblocks_ad: Int64) {
    let rv: Int64 = 0
    let outputMessage: Array<Int8> = Array<Int8>(BlockSize)
    var i: Int64
    while (i < nb_it) {
        let r_size: Int64 = (if((i == nblocks_m - 1)) { mlen - i * BlockSize } else { BlockSize })
        // Compute mask for the next message
        next message            lfsr_step()
        if (i < nblocks_m)            {
                // Compute ciphertext block
                computeCipherBlock(m, rv, r_size, output, outOff);
                if (forEncryption)
                {
                    Array::copyOf(buffer,  r_size);
                }
                else
                {
                    System.arraycopy(m, rv, outputMessage, 0, r_size) {
            ;
                }

                outOff += r_size;
                rv += r_size
        }
        if (i > 0 && i <= nblocks_c)            {
                //get_c_block: Compute tag for ciphertext block
                int block_offset = (i - 1) * BlockSize;
                // If clen is divisible by BLOCK_SIZE, add an additional padding block
                if (block_offset == mlen)
                {
                    buffer.fill(1, BlockSize, (byte)0);
                    buffer[0] = 0x01;
                }
                else
                {
                    int r_clen = mlen - block_offset;
                    // Fill with ciphertext if available
                    if (BlockSize <= r_clen)
                    { // enough ciphertext
                        Array::copyOf(previous_outputMessage,  BlockSize);
                    }
                    else
                    { // not enough ciphertext, need to pad
                        if (r_clen > 0) // c might be nullptr
                        {
                            Array::copyOf(previous_outputMessage,  r_clen);
                            buffer.fill(r_clen, BlockSize, (byte)0);
                            buffer[r_clen] = 0x01;
                        }
                    }
                }

                absorbCiphertext() {
        }
        // If there is any AD left, compute tag for AD block
        for AD block            if (i + 1 < nblocks_ad)            {
                absorbAAD();
            }
        // Cyclically shift the mask buffers
        // Value of next_mask will be computed in the next iteration
        mask buffersxt iteration            swapMasks()
        Array::copyOf(outputMessage,  BlockSize)
        ++i
    }
    nb_its = i
    }

    static public func xorTo(len: Int64, x: Array<Int8>, y: Array<Int8>, z: Array<Int8>) {
    for (i in 0..len) {
        z[i] ^= x[i] ^ y[i]
    }
    }

}