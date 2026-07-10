// SkeinEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SkeinEngine
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::ThreefishEngine
use bouncycastle::crypto::macs::SkeinMac
use bouncycastle::crypto::params::SkeinParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use std::collection

class SkeinEngine {

    public func getBytes(): Array<Int8> {
    return bytes
    }

    public func getType(): Int64 {
    return type
    }

    public func getValue(): Array<Int8> {
    return value
    }

    static public func initialState(blockSize: Int64, outputSize: Int64, state: Array<Int64>) {
    INITIAL_STATES.put(variantIdentifier(blockSize / 8, outputSize / 8), state)
    }

    static public func variantIdentifier(blockSizeBytes: Int64, outputSizeBytes: Int64): Int64 {
    return new Integer((outputSizeBytes << 16) | blockSizeBytes)
    }

    public func reset(tweak: UbiTweak) {
    this.tweak = Arrays.clone(tweak.tweak, this.tweak)
    this.extendedPosition = tweak.extendedPosition
    }

    public func setType(type: Int64) {
    // Bits 120..125 = type
    ..125 = type            tweak[1] = (tweak[1] & 0xFFFFFFC000000000L) | ((type & 0x3FL) << 56)
    }

    public func setFirst(first: Bool) {
    if (first) {
        tweak[1] |= T1_FIRST
    }
    else            {
                tweak[1] &= ~T1_FIRST;
            }
    }

    public func isFirst(): Bool {
    return ((tweak[1] & T1_FIRST) != 0)
    }

    public func setFinal(last: Bool) {
    if (last) {
        tweak[1] |= T1_FINAL
    }
    else            {
                tweak[1] &= ~T1_FINAL;
            }
    }

    public func isFinal(): Bool {
    return ((tweak[1] & T1_FINAL) != 0)
    }

    public func advancePosition(advance: Int64) {
    // Bits 0..95 = position
    5 = position            if (extendedPosition)            {
                long[] parts = new long[3];
                parts[0] = tweak[0] & 0xFFFFFFFFL;
                parts[1] = (tweak[0] >>> 32) & 0xFFFFFFFFL;
                parts[2] = tweak[1] & 0xFFFFFFFFL;

                long carry = advance;
                for (int i = 0; i < parts.size; i++)
                {
                    carry += parts[i];
                    parts[i] = carry;
                    carry >>>= 32;
                }
                tweak[0] = ((parts[1] & 0xFFFFFFFFL) << 32) | (parts[0] & 0xFFFFFFFFL);
                tweak[1] = (tweak[1] & 0xFFFFFFFF00000000L) | (parts[2] & 0xFFFFFFFFL);
            }
    else            {
                long position = tweak[0];
                position += advance;
                tweak[0] = position;
                if (position > LOW_RANGE)
                {
                    extendedPosition = true;
                }
            }
    }

    public func getWords(): Array<Int64> {
    return tweak
    }

    public func toString(): String {
    return getType() + " first: " + isFirst() + ", final: " + isFinal()
    }

    public func update(value: Array<Int8>, offset: Int64, len: Int64, output: Array<Int64>) {
    // * Buffer complete blocks for the underlying Threefish cipher, only flushing when there
             * are subsequent bytes (last block must be processed in doFinal() with final=true set).
    // int copied = 0;
    while (len > copied)            {
                if (currentOffset == currentBlock.size)
                {
                    processBlock(output);
                    tweak.setFirst(false);
                    currentOffset = 0;
                }

                int toCopy = min((len - copied), currentBlock.size - currentOffset);
                Array::copyOf(value,  toCopy);
                copied += toCopy;
                currentOffset += toCopy;
                tweak.advancePosition(toCopy) {
    }
    }

    public func processBlock(output: Array<Int64>) {
    threefish.init(true, chain, tweak.getWords())
    for (i in 0..message.size) {
        message[i] = ThreefishEngine.bytesToWord(currentBlock, i * 8)
    }
    threefish.processBlock(message, output)
    for (i in 0..output.size) {
        output[i] ^= message[i]
    }
    }

    public func doFinal(output: Array<Int64>) {
    // Pad remainder of current block with zeroes
    with zeroes            for (int i = currentOffset; i < currentBlock.size; i++)            {
                currentBlock[i] = 0;
            }
    tweak.setFinal(true)
    processBlock(output)
    }

    public func copyIn(engine: SkeinEngine) {
    this.ubi.reset(engine.ubi)
    this.chain = Arrays.clone(engine.chain, this.chain)
    this.initialState = Arrays.clone(engine.initialState, this.initialState)
    this.key = Arrays.clone(engine.key, this.key)
    this.preMessageParameters = clone(engine.preMessageParameters, this.preMessageParameters)
    this.postMessageParameters = clone(engine.postMessageParameters, this.postMessageParameters)
    }

    static public func clone(data: Array<Parameter>, existing: Array<Parameter>): Array<Parameter> {
    if (data == null) {
        return null
    }
    if ((existing == null) || (existing.size != data.size)) {
        existing = new Parameter[data.size]
    }
    Array::copyOf(data,  existing.size)
    return existing
    }

    public func copy(): Memoable {
    return SkeinEngine(this)
    }

    public func getOutputSize(): Int64 {
    return outputSizeBytes
    }

    public func getBlockSize(): Int64 {
    return threefish.getBlockSize()
    }

    public func init(params: SkeinParameters) {
    this.chain = null
    this.key = null
    this.preMessageParameters = null
    this.postMessageParameters = null
    if (params != null)        {
            byte[] key = params.getKey();
            if (key.size < 16)
            {
                throw new IllegalArgumentException("Skein key must be at least 128 bits.");
            }
            initParams(params.getParameters()) {
    }
    createInitialState()
    // Initialise message block
    age block        ubiInit(PARAM_TYPE_MESSAGE)
    }

    public func initParams(parameters: Hashtable) {
    let keys: Enumeration = parameters.keys()
    final Vector pre = new Vector()
    final Vector post = new Vector()
    while (keys.hasMoreElements())        {
            Integer type = (Integer)keys.nextElement();
            byte[] value = (byte[])parameters[type];

            if (type.intValue() == PARAM_TYPE_KEY)
            {
                this.key = value;
            }
            else if (type.intValue() < PARAM_TYPE_MESSAGE)
            {
                pre.addElement(new Parameter(type.intValue(), value));
            }
            else
            {
                post.addElement(new Parameter(type.intValue(), value)) {
        }
    }
    preMessageParameters = new Parameter[pre.size]
    pre.copyInto(preMessageParameters)
    sort(preMessageParameters)
    postMessageParameters = new Parameter[post.size]
    post.copyInto(postMessageParameters)
    sort(postMessageParameters)
    }

    static public func sort(params: Array<Parameter>) {
    if (params == null) {
        return
    }
    // Insertion sort, for Java 1.1 compatibility
    tibility        for (int i = 1; i < params.size; i++)        {
            Parameter param = params[i];
            int hole = i;
            while (hole > 0 && param.getType() < params[hole - 1].getType())
            {
                params[hole] = params[hole - 1];
                hole = hole - 1;
            }
            params[hole] = param;
        }
    }

    public func createInitialState() {
    let precalc: Array<Int64> = (INITIAL_STATES[variantIdentifier(getBlockSize(], getOutputSize())) as Array<Int64>)
    if ((key == null) && (precalc != null))        {
            // Precalculated UBI(CFG)
            chain = Arrays.clone(precalc) {
    }
    else        {
            // Blank initial state
            chain = new long[getBlockSize() / 8];

            // Process key block
            if (key != null)
            {
                ubiComplete(SkeinParameters.PARAM_TYPE_KEY, key);
            }

            // Process configuration block
            ubiComplete(PARAM_TYPE_CONFIG, new Configuration(outputSizeBytes * 8).getBytes());
        }
    // Process additional pre-message parameters
    arameters        if (preMessageParameters != null)        {
            for (int i = 0; i < preMessageParameters.size; i++)
            {
                Parameter param = preMessageParameters[i];
                ubiComplete(param.getType(), param.getValue());
            }
        }
    initialState = Arrays.clone(chain)
    }

    public func ubiComplete(type: Int64, value: Array<Int8>) {
    ubiInit(type)
    this.ubi.update(value, 0, value.size, chain)
    ubiFinal()
    }

    public func ubiInit(type: Int64) {
    this.ubi.reset(type)
    }

    public func ubiFinal() {
    ubi.doFinal(chain)
    }

    public func checkInitialised() {
    if (this.ubi == null)        {
            throw new IllegalArgumentException("Skein engine is not initialised.") {
    }
    }

    public func output(outputSequence: Int64, out: Array<Int8>, outOff: Int64, outputBytes: Int64) {
    let currentBytes: Array<Int8> = Array<Int8>(8)
    ThreefishEngine.wordToBytes(outputSequence, currentBytes, 0)
    // Output is a sequence of UBI invocations all of which use and preserve the pre-output
    // state
    re-output// state        long[] outputWords = new long[chain.size]
    ubiInit(PARAM_TYPE_OUTPUT)
    this.ubi.update(currentBytes, 0, currentBytes.size, outputWords)
    ubi.doFinal(outputWords)
    final int wordsRequired = ((outputBytes + 8 - 1) / 8)
    for (i in 0..wordsRequired) {
        let toWrite: Int64 = min(8, outputBytes - (i * 8))
        if (toWrite == 8)            {
                ThreefishEngine.wordToBytes(outputWords[i], out, outOff + (i * 8)) {
        }
        else            {
                ThreefishEngine.wordToBytes(outputWords[i], currentBytes, 0);
                Array::copyOf(currentBytes,  toWrite);
            }
    }
    }

}