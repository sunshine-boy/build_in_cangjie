// SkeinEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SkeinEngine
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::ThreefishEngine
use bouncycastle::crypto::macs::SkeinMac
use bouncycastle::crypto::params::SkeinParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use std::collection

class SkeinEngine {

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
    return (outputSizeBytes << 16 | blockSizeBytes)
    }

    public func toString(): String {
    return getType() + " first: " + isFirst() + ", final: " + isFinal()
    }

    public func processBlock(output: Array<Int64>) {
    threefish.init(true, chain, tweak.getWords())
    Pack.littleEndianToLong(currentBlock, 0, message)
    threefish.processBlock(message, output)
    for (i in 0..output.size) {
        output[i] ^= message[i]
    }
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

    public func reset(other: Memoable) {
    let s: SkeinEngine = (other as SkeinEngine)
    if ((getBlockSize() != s.getBlockSize()) || (outputSizeBytes != s.outputSizeBytes))        {
            throw new IllegalArgumentException("Incompatible parameters in provided SkeinEngine.") {
    }
    copyIn(s)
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
            ubiComplete(PARAM_TYPE_CONFIG, new Configuration(outputSizeBytes * 8L).getBytes());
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

    public func update(in: Int8) {
    singleByte[0] = in
    update(singleByte, 0, 1)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    checkInitialised()
    if (out.size < (outOff + outputSizeBytes))        {
            throw new OutputLengthException("Output buffer is too short to hold output") {
    }
    // Finalise message block
    age block        ubiFinal()
    // Process additional post-message parameters
    arameters        if (postMessageParameters != null)        {
            for (int i = 0; i < postMessageParameters.size; i++)
            {
                Parameter param = postMessageParameters[i];
                ubiComplete(param.getType(), param.getValue());
            }
        }
    // Perform the output transform
    transform        final int blockSize = getBlockSize()
    final int blocksRequired = ((outputSizeBytes + blockSize - 1) / blockSize)
    for (i in 0..blocksRequired) {
        final int toWrite = min(blockSize, outputSizeBytes - (i * blockSize))
        output(i, out, outOff + (i * blockSize), toWrite)
    }
    reset()
    return outputSizeBytes
    }

    public func output(outputSequence: Int64, out: Array<Int8>, outOff: Int64, outputBytes: Int64) {
    let currentBytes: Array<Int8> = Array<Int8>(8)
    Pack.longToLittleEndian(outputSequence, currentBytes, 0)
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
                Pack.longToLittleEndian(outputWords[i], out, outOff + (i * 8)) {
        }
        else            {
                Pack.longToLittleEndian(outputWords[i], currentBytes, 0);
                Array::copyOf(currentBytes,  toWrite);
            }
    }
    }

}