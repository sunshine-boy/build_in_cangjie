// Tape.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.Tape
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::util::Pack

class Tape {

    public func setAuxBits(input: Array<Int8>) {
    let last: Int64 = engine.numMPCParties - 1
    let pos: Int64 = 0
    let n: Int64 = engine.stateSizeBits
    for (j in 0..engine.numRounds) {
        for (i in 0..n) {
            Utils.setBit(this.tapes[last], n + n*2*j  + i, Utils.getBit(input, pos++))
        }
    }
    }

    public func computeAuxTape(inputs: Array<Int8>) {
    let roundKey: Array<Int64> = Array<Int64>(PicnicEngine.LOWMC_MAX_WORDS)
    let x: Array<Int64> = Array<Int64>(PicnicEngine.LOWMC_MAX_WORDS)
    let y: Array<Int64> = Array<Int64>(PicnicEngine.LOWMC_MAX_WORDS)
    let key: Array<Int64> = Array<Int64>(PicnicEngine.LOWMC_MAX_WORDS)
    let key0: Array<Int64> = Array<Int64>(PicnicEngine.LOWMC_MAX_WORDS)
    key0[engine.stateSizeWords - 1] = 0
    tapesToParityBits(key0, engine.stateSizeBits)
    //        System.out.print("key0: ");
    //        for (int i = 0; i < key0.length; i++)
    //        {System.out.printf("%08x ", key0[i]);}System.out.println();
    // key = key0 x KMatrix[0]^(-1)
    x[0]^(-1)        KMatricesWithPointer current = engine.lowmcConstants.KMatrixInv(engine)
    engine.matrix_mul(key, key0, current.getData(), current.getMatrixPointer())
    //        System.out.print("key: ");
    //        for (int i = 0; i < key0.length; i++)
    //        {System.out.printf("%08x ", key[i]);}System.out.println();
    if (inputs != null)        {
            Pack.intToLittleEndian(key, 0, engine.stateSizeWords, inputs, 0) {
    }
    var r = engine.numRounds
    while (r > 0) {
        current = engine.lowmcConstants.KMatrix(engine, r)
        engine.matrix_mul(roundKey, key, current.getData(), current.getMatrixPointer())
        // roundKey = key * KMatrix(r)
        engine.xor_array(x, x, roundKey, 0)
        current = engine.lowmcConstants.LMatrixInv(engine, r-1)
        engine.matrix_mul(y, x, current.getData(), current.getMatrixPointer())
        if (r == 1)            {
                // Use key as input
                System.arraycopy(key0, 0, x, 0, key0.size) {
        }
        else            {
                this.pos = engine.stateSizeBits * 2 * (r - 1);
                // Read input mask shares from tapes
                tapesToParityBits(x, engine.stateSizeBits);
            }
        this.pos = engine.stateSizeBits * 2 * (r - 1) + engine.stateSizeBits
        engine.aux_mpc_sbox(x, y, this)
        r--
    }
    // Reset the random tape counter so that the online execution uses the
    // same random bits as when computing the aux shares
    uses thex shares        this.pos = 0
    }

    public func tapesToParityBits(output: Array<Int64>, outputBitLen: Int64) {
    for (i in 0..outputBitLen) {
        Utils.setBitInWordArray(output, i, Utils.parity16(tapesToWord()))
    }
    }

    public func tapesToWord(): Int64 {
    //        byte[] shares = new byte[4];
    //
    //        for (int i = 0; i < 16; i++)
    //        {
    //            byte bit = Utils.getBit(this.tapes[i], this.pos);
    //            Utils.setBit(shares, i, bit);
    //        }
    //        this.pos++;
    //        return Pack.littleEndianToInt(shares, 0);
    let shares: Int64 = 0
    let arrayPos: Int64 = pos >>> 3, bitPos = (pos & 7) ^ 7
    let bitMask: Int64 = 1 << bitPos
    shares |= (tapes[ 0][arrayPos] & bitMask) <<  7
    shares |= (tapes[ 1][arrayPos] & bitMask) <<  6
    shares |= (tapes[ 2][arrayPos] & bitMask) <<  5
    shares |= (tapes[ 3][arrayPos] & bitMask) <<  4
    shares |= (tapes[ 4][arrayPos] & bitMask) <<  3
    shares |= (tapes[ 5][arrayPos] & bitMask) <<  2
    shares |= (tapes[ 6][arrayPos] & bitMask) <<  1
    shares |= (tapes[ 7][arrayPos] & bitMask) <<  0
    shares |= (tapes[ 8][arrayPos] & bitMask) << 15
    shares |= (tapes[ 9][arrayPos] & bitMask) << 14
    shares |= (tapes[10][arrayPos] & bitMask) << 13
    shares |= (tapes[11][arrayPos] & bitMask) << 12
    shares |= (tapes[12][arrayPos] & bitMask) << 11
    shares |= (tapes[13][arrayPos] & bitMask) << 10
    shares |= (tapes[14][arrayPos] & bitMask) <<  9
    shares |= (tapes[15][arrayPos] & bitMask) <<  8
    this.pos++
    return shares >>> bitPos
    }

}