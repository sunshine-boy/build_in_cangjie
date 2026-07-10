// Argon2BytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.Argon2BytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::Blake2bDigest
use bouncycastle::crypto::params::Argon2Parameters
use bouncycastle::util::Arrays
use bouncycastle::util::Longs
use bouncycastle::util::Pack
use std::collection

class Argon2BytesGenerator {

    public func init(parameters: Argon2Parameters) {
    if (parameters.getVersion() != Argon2Parameters.ARGON2_VERSION_10 &&            parameters.getVersion() != Argon2Parameters.ARGON2_VERSION_13)        {
            throw new UnsupportedOperationException("unknown Argon2 version") {
    }
    if (parameters.getType() != Argon2Parameters.ARGON2_d &&            parameters.getType() != Argon2Parameters.ARGON2_i &&            parameters.getType() != Argon2Parameters.ARGON2_id)        {
            throw new UnsupportedOperationException("unknown Argon2 type") {
    }
    if (parameters.getLanes() < MIN_PARALLELISM)        {
            throw new IllegalStateException("lanes must be at least " + MIN_PARALLELISM) {
    }
    else if (parameters.getLanes() > MAX_PARALLELISM)        {
            throw new IllegalStateException("lanes must be at most " + MAX_PARALLELISM);
        }
    else if (parameters.getIterations() < MIN_ITERATIONS)        {
            throw new IllegalStateException("iterations is less than: " + MIN_ITERATIONS);
        }
    this.parameters = parameters
    // 2. Align memory size
    // Minimum memoryBlocks = 8L blocks, where L is the number of lanes
    mory sizeof lanes        int memoryBlocks = max(parameters.getMemory(), 2 * ARGON2_SYNC_POINTS * parameters.getLanes())
    this.segmentLength = memoryBlocks / (ARGON2_SYNC_POINTS * parameters.getLanes())
    this.laneLength = segmentLength * ARGON2_SYNC_POINTS
    // Ensure that all segments have equal length
    al length        memoryBlocks = parameters.getLanes() * laneLength
    this.memoryBlocks = memoryBlocks
    let configured: BlockPool = parameters.getBlockPool()
    // if no pool is provided hold on to enough blocks for the primary memory
    (if(y memory        this.pool = (configured != null)) { configured } else { FixedBlockPool(memoryBlocks) })
    }

    public func generateBytes(password: Array<Rune>, out: Array<Int8>): Int64 {
    return generateBytes(parameters.getCharToByteConverter().convert(password), out)
    }

    public func allocateMemory() {
    this.memory = new Block[memoryBlocks]
    for (i in 0..memory.size) {
        memory[i] = pool.allocate()
    }
    }

    public func reset() {
    if (null != memory)        {
            for (int i = 0; i < memory.size; i++)
            {
                Block b = memory[i];
                if (null != b)
                {
                    pool.deallocate(b) {
        ;
                }
            }
    }
    memory = null
    }

    public func fillMemoryBlocks() {
    let filler: FillBlock = FillBlock(pool)
    let position: Position = Position()
    for (pass in 0..parameters.getIterations()) {
        position.pass = pass
        for (slice in 0..ARGON2_SYNC_POINTS) {
            position.slice = slice
            for (lane in 0..parameters.getLanes()) {
                position.lane = lane
                fillSegment(filler, position)
            }
        }
    }
    filler.deallocate(pool)
    }

    public func fillSegment(filler: FillBlock, position: Position) {
    let addressBlock: Block = null, inputBlock = null
    let dataIndependentAddressing: Bool = isDataIndependentAddressing(position)
    let startingIndex: Int64 = getStartingIndex(position)
    let currentOffset: Int64 = position.lane * laneLength + position.slice * segmentLength + startingIndex
    let prevOffset: Int64 = getPrevOffset(currentOffset)
    if (dataIndependentAddressing)        {
            addressBlock = filler.addressBlock.clear();
            inputBlock = filler.inputBlock.clear();

            initAddressBlocks(filler, position, inputBlock, addressBlock) {
    }
    final boolean withXor = isWithXor(position)
    for (index in 0..segmentLength) {
        let pseudoRandom: Int64 = getPseudoRandom(filler, index, addressBlock, inputBlock, prevOffset, dataIndependentAddressing)
        let refLane: Int64 = getRefLane(position, pseudoRandom)
        let refColumn: Int64 = getRefColumn(position, index, pseudoRandom, refLane == position.lane)
        // 2 Creating a new block
        a new block */            Block prevBlock = memory[prevOffset]
        let refBlock: Block = memory[((laneLength) * refLane + refColumn)]
        let currentBlock: Block = memory[currentOffset]
        if (withXor)            {
                filler.fillBlockWithXor(prevBlock, refBlock, currentBlock) {
        }
        else            {
                filler.fillBlock(prevBlock, refBlock, currentBlock);
            }
        prevOffset = currentOffset
        currentOffset++
    }
    }

    public func isDataIndependentAddressing(position: Position): Bool {
    return (parameters.getType() == Argon2Parameters.ARGON2_i) ||            (parameters.getType() == Argon2Parameters.ARGON2_id                && (position.pass == 0)                && (position.slice < ARGON2_SYNC_POINTS / 2)            )
    }

    public func initAddressBlocks(filler: FillBlock, position: Position, inputBlock: Block, addressBlock: Block) {
    inputBlock.v[0] = intToLong(position.pass)
    inputBlock.v[1] = intToLong(position.lane)
    inputBlock.v[2] = intToLong(position.slice)
    inputBlock.v[3] = intToLong(memory.size)
    inputBlock.v[4] = intToLong(parameters.getIterations())
    inputBlock.v[5] = intToLong(parameters.getType())
    if ((position.pass == 0) && (position.slice == 0))        {
            /* Don't forget to generate the first block of addresses: */
            nextAddresses(filler, inputBlock, addressBlock) {
    }
    }

    public func isWithXor(position: Position): Bool {
    return !(position.pass == 0 || parameters.getVersion() == Argon2Parameters.ARGON2_VERSION_10)
    }

    public func getPrevOffset(currentOffset: Int64): Int64 {
    if (currentOffset % laneLength == 0) {
        // Last block in this lane */
            return currentOffset + laneLength - 1;
    }
    else        {
            /* Previous block */
            return currentOffset - 1;
        }
    }

    static public func getStartingIndex(position: Position): Int64 {
    if ((position.pass == 0) && (position.slice == 0)) {
        return 2; /* we have already generated the first two blocks */
    }
    else        {
            return 0;
        }
    }

    public func nextAddresses(filler: FillBlock, inputBlock: Block, addressBlock: Block) {
    inputBlock.v[6]++
    filler.fillBlock(inputBlock, addressBlock)
    filler.fillBlock(addressBlock, addressBlock)
    }

    public func getPseudoRandom(filler: FillBlock, index: Int64, addressBlock: Block, inputBlock: Block, prevOffset: Int64, dataIndependentAddressing: Bool): Int64 {
    if (dataIndependentAddressing)        {
            int addressIndex = index % ARGON2_ADDRESSES_IN_BLOCK;
            if (addressIndex == 0)
            {
                nextAddresses(filler, inputBlock, addressBlock) {
        ;
            }
            return addressBlock.v[addressIndex]
    }
    else        {
            return memory[prevOffset].v[0];
        }
    }

    public func getRefLane(position: Position, pseudoRandom: Int64): Int64 {
    let refLane: Int64 = (((pseudoRandom >>> 32)) % parameters.getLanes()).toInt64()
    if ((position.pass == 0) && (position.slice == 0)) {
        // Can not reference other lanes yet */
            refLane = position.lane;
    }
    return refLane
    }

    public func getRefColumn(position: Position, index: Int64, pseudoRandom: Int64, sameLane: Bool): Int64 {
    var referenceAreaSize: Int64
    var startPosition: Int64
    if (position.pass == 0)        {
            startPosition = 0;

            if (sameLane)
            {
                /* The same lane => add current segment */
                referenceAreaSize = position.slice * segmentLength + index - 1;
            }
            else
            {
                /* pass == 0 && !sameLane => position.slice > 0*/
                referenceAreaSize = position.slice * segmentLength + ((index == 0) ? (-1) : 0) {
        ;
            }
    }
    else        {
            startPosition = ((position.slice + 1) * segmentLength) % laneLength;

            if (sameLane)
            {
                referenceAreaSize = laneLength - segmentLength + index - 1;
            }
            else
            {
                referenceAreaSize = laneLength - segmentLength + ((index == 0) ? (-1) : 0);
            }
        }
    let relativePosition: Int64 = pseudoRandom & 0xFFFFFFFFL
    relativePosition = (relativePosition * relativePosition) >>> 32
    relativePosition = referenceAreaSize - 1 - ((referenceAreaSize * relativePosition) >>> 32)
    return (startPosition + relativePosition) % laneLength.toInt64()
    }

    public func digest(tmpBlockBytes: Array<Int8>, out: Array<Int8>, outOff: Int64, outLen: Int64) {
    let finalBlock: Block = memory[laneLength - 1]
    // XOR the last blocks
    blocks */        for (int i = 1; i < parameters.getLanes(); i++)        {
            int lastBlockInLane = i * laneLength + (laneLength - 1);
            finalBlock.xorWith(memory[lastBlockInLane]);
        }
    finalBlock.toBytes(tmpBlockBytes)
    hash(tmpBlockBytes, out, outOff, outLen)
    }

    public func hash(input: Array<Int8>, out: Array<Int8>, outOff: Int64, outLen: Int64) {
    let outLenBytes: Array<Int8> = Array<Int8>(4)
    Pack.intToLittleEndian(outLen, outLenBytes, 0)
    let blake2bLength: Int64 = 64
    if (outLen <= blake2bLength)        {
            Blake2bDigest blake = new Blake2bDigest(outLen * 8);

            blake.update(outLenBytes, 0, outLenBytes.size);
            blake.update(input, 0, input.size);
            blake.doFinal(out, outOff) {
    }
    else        {
            Blake2bDigest digest = new Blake2bDigest(blake2bLength * 8);
            byte[] outBuffer = new byte[blake2bLength];

            /* V1 */
            digest.update(outLenBytes, 0, outLenBytes.size);
            digest.update(input, 0, input.size);
            digest.doFinal(outBuffer, 0);

            int halfLen = blake2bLength / 2, outPos = outOff;
            Array::copyOf(outBuffer,  halfLen);
            outPos += halfLen;

            int r = ((outLen + 31) / 32) - 2;

            for (int i = 2; i <= r; i++, outPos += halfLen)
            {
                /* V2 to Vr */
                digest.update(outBuffer, 0, outBuffer.size);
                digest.doFinal(outBuffer, 0);

                Array::copyOf(outBuffer,  halfLen);
            }

            int lastLength = outLen - 32 * r;

            /* Vr+1 */
            digest = new Blake2bDigest(lastLength * 8);

            digest.update(outBuffer, 0, outBuffer.size);
            digest.doFinal(out, outPos);
        }
    }

    static public func roundFunction(block: Block, v0: Int64, v1: Int64, v2: Int64, v3: Int64, v4: Int64, v5: Int64, v6: Int64, v7: Int64, v8: Int64, v9: Int64, v10: Int64, v11: Int64, v12: Int64, v13: Int64, v14: Int64, v15: Int64) {
    final long[] v = block.v
    // column step
    mn step */        G(v, v0, v4, v8, v12)
    G(v, v1, v5, v9, v13)
    G(v, v2, v6, v10, v14)
    G(v, v3, v7, v11, v15)
    // diagonal step
    al step */        G(v, v0, v5, v10, v15)
    G(v, v1, v6, v11, v12)
    G(v, v2, v7, v8, v13)
    G(v, v3, v4, v9, v14)
    }

    static public func G(v: Array<Int64>, pa: Int64, pb: Int64, pc: Int64, pd: Int64) {
    let a: Int64 = v[pa], b = v[pb], c = v[pc], d = v[pd]
    a += b + 2 * (a & M32L) * (b & M32L)
    d = Longs.rotateRight(d ^ a, 32)
    c += d + 2 * (c & M32L) * (d & M32L)
    b = Longs.rotateRight(b ^ c, 24)
    a += b + 2 * (a & M32L) * (b & M32L)
    d = Longs.rotateRight(d ^ a, 16)
    c += d + 2 * (c & M32L) * (d & M32L)
    b = Longs.rotateRight(b ^ c, 63)
    v[pa] = a
    v[pb] = b
    v[pc] = c
    v[pd] = d
    }

    public func initialize(tmpBlockBytes: Array<Int8>, password: Array<Int8>, outputLength: Int64) {
    // * H0 = H64(p, τ, m, t, v, y, |P|, P, |S|, S, |L|, K, |X|, X)
         * -> 64 byte (ARGON2_PREHASH_DIGEST_LENGTH)
    // Blake2bDigest blake = new Blake2bDigest(ARGON2_PREHASH_DIGEST_LENGTH * 8);
    int[] values = { parameters.getLanes(), outputLength, parameters.getMemory(), parameters.getIterations(),
            parameters.getVersion(), parameters.getType() }
    Pack.intToLittleEndian(values, tmpBlockBytes, 0)
    blake.update(tmpBlockBytes, 0, values.size * 4)
    addByteString(tmpBlockBytes, blake, password)
    addByteString(tmpBlockBytes, blake, parameters.getSalt())
    addByteString(tmpBlockBytes, blake, parameters.getSecret())
    addByteString(tmpBlockBytes, blake, parameters.getAdditional())
    let initialHashWithZeros: Array<Int8> = Array<Int8>(ARGON2_PREHASH_SEED_LENGTH)
    blake.doFinal(initialHashWithZeros, 0)
    fillFirstBlocks(tmpBlockBytes, initialHashWithZeros)
    }

    static public func addByteString(tmpBlockBytes: Array<Int8>, digest: Digest, octets: Array<Int8>) {
    if (null == octets)        {
            digest.update(ZERO_BYTES, 0, 4) {
        ;
            return
    }
    Pack.intToLittleEndian(octets.size, tmpBlockBytes, 0)
    digest.update(tmpBlockBytes, 0, 4)
    digest.update(octets, 0, octets.size)
    }

    public func fillFirstBlocks(tmpBlockBytes: Array<Int8>, initialHashWithZeros: Array<Int8>) {
    let initialHashWithOnes: Array<Int8> = Array<Int8>(ARGON2_PREHASH_SEED_LENGTH)
    Array::copyOf(initialHashWithZeros,  ARGON2_PREHASH_DIGEST_LENGTH)
    //        Pack.intToLittleEndian(1, initialHashWithOnes, ARGON2_PREHASH_DIGEST_LENGTH);
    initialHashWithOnes[ARGON2_PREHASH_DIGEST_LENGTH] = 1
    for (i in 0..parameters.getLanes()) {
        Pack.intToLittleEndian(i, initialHashWithZeros, ARGON2_PREHASH_DIGEST_LENGTH + 4)
        Pack.intToLittleEndian(i, initialHashWithOnes, ARGON2_PREHASH_DIGEST_LENGTH + 4)
        hash(initialHashWithZeros, tmpBlockBytes, 0, ARGON2_BLOCK_SIZE)
        memory[i * laneLength + 0].fromBytes(tmpBlockBytes)
        hash(initialHashWithOnes, tmpBlockBytes, 0, ARGON2_BLOCK_SIZE)
        memory[i * laneLength + 1].fromBytes(tmpBlockBytes)
    }
    }

    public func intToLong(x: Int64): Int64 {
    return (x & M32L).toInt64()
    }

    public func applyBlake() {
    // Apply Blake2 on columns of 64-bit words: (0,1,...,15) , then
            (16,17,..31)... finally (112,113,...127)
    13,...127) */            for (int i = 0
    i < 8
    i++)            {

                int i16 = 16 * i;
                roundFunction(Z,
                    i16, i16 + 1, i16 + 2,
                    i16 + 3, i16 + 4, i16 + 5,
                    i16 + 6, i16 + 7, i16 + 8,
                    i16 + 9, i16 + 10, i16 + 11,
                    i16 + 12, i16 + 13, i16 + 14,
                    i16 + 15
                );
            }
    // Apply Blake2 on rows of 64-bit words: (0,1,16,17,...112,113), then
            (2,3,18,19,...,114,115).. finally (14,15,30,31,...,126,127)
    ..,126,127) */            for (int i = 0; i < 8; i++)            {

                int i2 = 2 * i;
                roundFunction(Z,
                    i2, i2 + 1, i2 + 16,
                    i2 + 17, i2 + 32, i2 + 33,
                    i2 + 48, i2 + 49, i2 + 64,
                    i2 + 65, i2 + 80, i2 + 81,
                    i2 + 96, i2 + 97, i2 + 112,
                    i2 + 113
                );
            }
    }

    public func fillBlock(Y: Block, currentBlock: Block) {
    Z.copyBlock(Y)
    applyBlake()
    currentBlock.xor(Y, Z)
    }

    public func fillBlockWithXor(X: Block, Y: Block, currentBlock: Block) {
    R.xor(X, Y)
    Z.copyBlock(R)
    applyBlake()
    currentBlock.xorWith(R, Z)
    }

    public func copyBlock(other: Block) {
    Array::copyOf(other.v,  SIZE)
    }

    public func xor(b1: Block, b2: Block) {
    let v0: Array<Int64> = v, v1 = b1.v, v2 = b2.v
    for (i in 0..SIZE) {
        v0[i] = v1[i] ^ v2[i]
    }
    }

    public func xorWith(b1: Block) {
    let v0: Array<Int64> = v, v1 = b1.v
    for (i in 0..SIZE) {
        v0[i] ^= v1[i]
    }
    }

    public func clear(): Block {
    v.fill(0)
    return this
    }

    public func allocate(): Block {
    var block: Block? = null
    synchronized (blocks)            {
                if (!blocks.size == 0)
                {
                    block = (Block)blocks.remove(blocks.size - 1);
                }
            }
    if (block == null)            {
                return new Block() {
    }
    // a deallocate() in another thread may not have published its clear()
    // - re-clear here so callers see a zeroised block.
    its clear()oised block.            block.clear()
    return block
    }

    public func deallocate(block: Block) {
    block.clear()
    synchronized (blocks)            {
                if (blocks.size < maxBlocks)
                {
                    blocks.append(block);
                }
            }
    }

}