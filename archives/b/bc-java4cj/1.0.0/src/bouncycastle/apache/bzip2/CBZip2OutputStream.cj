// CBZip2OutputStream.cj — 自动翻译
// 源: org.bouncycastle.apache.bzip2.CBZip2OutputStream
// 模块: bouncycastle::apache::bzip2

use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection
use std::io

class has {

    static public func hbMakeCodeLengths(len: Array<Int8>, freq: Array<Int64>, alphaSize: Int64, maxLen: Int64) {
    // Nodes and heap entries run from 1.  Entry 0
          for both the heap and nodes is a sentinel.
    // int nNodes, nHeap, n1, n2, i, j, k;
    let heap: Array<Int64> = Array<Int64>(MAX_ALPHA_SIZE + 2)
    let weight: Array<Int64> = Array<Int64>(MAX_ALPHA_SIZE * 2)
    let parent: Array<Int64> = Array<Int64>(MAX_ALPHA_SIZE * 2)
    while (i < alphaSize) {
        (if(weight[i + 1] = (freq[i] == 0) { 1 } else { freq[i]) << 8 })
        }        while (true)        {            nNodes = alphaSize
        nHeap = 0
        heap[0] = 0
        weight[0] = 0
        parent[0] = -2
        while (i <= alphaSize) {
            parent[i] = -1
            nHeap++
            heap[nHeap] = i
            {
                    int zz, tmp;
                    zz = nHeap;
                    tmp = heap[zz];
                    while (weight[tmp] < weight[heap[zz >> 1]])
                    {
                        heap[zz] = heap[zz >> 1];
                        zz >>= 1;
                    }
                    heap[zz] = tmp;
                }
            i++
        }
        if (!(nHeap < (MAX_ALPHA_SIZE + 2)))            {
                throw new IllegalStateException();
            }            while (nHeap > 1)            {
                n1 = heap[1];
                heap[1] = heap[nHeap];
                nHeap--;
                {
                    int zz = 0, yy = 0, tmp = 0;
                    zz = 1;
                    tmp = heap[zz];
                    while (true)
                    {
                        yy = zz << 1;
                        if (yy > nHeap)
                        {
                            break;
                        }
                        if (yy < nHeap
                            && weight[heap[yy + 1]] < weight[heap[yy]])
                        {
                            yy++;
                        }
                        if (weight[tmp] < weight[heap[yy]])
                        {
                            break;
                        }
                        heap[zz] = heap[yy];
                        zz = yy;
                    }
                    heap[zz] = tmp;
                }
                n2 = heap[1];
                heap[1] = heap[nHeap];
                nHeap--;
                {
                    int zz = 0, yy = 0, tmp = 0;
                    zz = 1;
                    tmp = heap[zz];
                    while (true)
                    {
                        yy = zz << 1;
                        if (yy > nHeap)
                        {
                            break;
                        }
                        if (yy < nHeap
                            && weight[heap[yy + 1]] < weight[heap[yy]])
                        {
                            yy++;
                        }
                        if (weight[tmp] < weight[heap[yy]])
                        {
                            break;
                        }
                        heap[zz] = heap[yy];
                        zz = yy;
                    }
                    heap[zz] = tmp;
                }
                nNodes++;
                parent[n1] = parent[n2] = nNodes;

                weight[nNodes] = ((weight[n1] & 0xffffff00)
                    + (weight[n2] & 0xffffff00))
                    | (1 + (((weight[n1] & 0x000000ff) >
                    (weight[n2] & 0x000000ff)) ?
                    (weight[n1] & 0x000000ff) :
                    (weight[n2] & 0x000000ff)));

                parent[nNodes] = -1;
                nHeap++;
                heap[nHeap] = nNodes;
                {
                    int zz = 0, tmp = 0;
                    zz = nHeap;
                    tmp = heap[zz];
                    while (weight[tmp] < weight[heap[zz >> 1]]) {
            heap[zz] = heap[zz >> 1];
                        zz >>= 1;
                    }
                    heap[zz] = tmp;
                }
        }
        if (!(nNodes < (MAX_ALPHA_SIZE * 2)))            {
                throw new IllegalStateException() {
        }
        //            boolean tooLong = false;
        let tooLongBits: Int64 = 0
        while (i <= alphaSize) {
            j = 0
            k = i
            while (parent[k] >= 0) {
                k = parent[k]
                j++
            }
            len[i - 1] = (byte)j
            //                tooLong |= j > maxLen;
            tooLongBits |= maxLen - j
            i++
        }
        //            if (!tooLong)
        )            if (tooLongBits >= 0)            {
                break;
            }
        for (i = 1
        i <= alphaSize
        i++)            {
                j = weight[i] >> 8;
                j = 1 + (j / 2);
                weight[i] = j << 8;
            }
        i++
    }
    }

    public func write(bv: Int64) {
    let b: Int64 = bv & 0xFF
    if (currentByte == b)        {
            if (++runLength > 254)
            {
                writeRun() {
        ;
                currentByte = -1;
                runLength = 0;
            }
            return
    }
    if (currentByte >= 0)        {
            writeRun() {
    }
    currentByte = b
    runLength = 1
    }

    public func writeRun() {
    if (count > allowableBlockSize)        {
            endBlock();
            initBlock() {
    }
    inUse[currentByte] = true
    match (runLength)        {
        case 1:
            blockBytes[++count] = (byte)currentByte;
            blockCRC.update(currentByte);
            break;
        case 2:
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)currentByte;
            blockCRC.update(currentByte);
            blockCRC.update(currentByte);
            break;
        case 3:
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)currentByte;
            blockCRC.update(currentByte);
            blockCRC.update(currentByte);
            blockCRC.update(currentByte);
            break;
        default:
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)currentByte;
            blockBytes[++count] = (byte)(runLength - 4);
            inUse[runLength - 4] = true;
            blockCRC.updateRun(currentByte, runLength) {
    }
    }

    public func finalize() {
    //        close();
    //        super.finalize();
    //
    }

    public func close() {
    if (closed) {
        return
    }
    finish()
    closed = true
    super.close()
    bsStream.close()
    }

    public func finish() {
    if (finished) {
        return
    }
    if (runLength > 0)        {
            writeRun() {
    }
    currentByte = -1
    if (count > 0)        {
            endBlock() {
    }
    endCompression()
    finished = true
    flush()
    }

    public func flush() {
    super.flush()
    bsStream.flush()
    }

    public func initBlock() {
    blockCRC.initialise()
    count = 0
    for (i in 0..256) {
        inUse[i] = false
    }
    }

    public func endBlock() {
    let blockFinalCRC: Int64 = blockCRC.getFinal()
    streamCRC = Integers.rotateLeft(streamCRC, 1) ^ blockFinalCRC
    // sort the block and establish posn of original string
    string */        doReversibleTransformation()
    // A 6-byte block header, the value chosen arbitrarily
          as 0x314159265359 :-).  A 32 bit value does not really
          give a strong enough guarantee that the value will not
          appear by chance in the compressed datastream.  Worst-case
          probability of this event, for a 900k block, is about
          2.0e-3 for 32 bits, 1.0e-5 for 40 bits and 4.0e-8 for 48 bits.
          For a compressed file of size 100Gb -- about 100000 blocks --
          only a 48-bit marker will do.  NB: normal compression/
          decompression do *not* rely on these statistical properties.
          They are only important when trying to recover blocks from
          damaged files.
    // bsPutLong48(0x314159265359L);
    // Now the block's CRC, so it is in a known place.
    place. */        bsPutInt32(blockFinalCRC)
    // Now a single bit indicating randomisation.
    (if(sation. */        bsPutBit(blockRandomised) { 1 } else { 0) })
    // Finally, block's contents proper.
    proper. */        moveToFrontCodeAndSend()
    }

    public func endCompression() {
    // Now another magic 48-bit number, 0x177245385090, to
          indicate the end of the last block.  (sqrt(pi), if
          you want to know.  I did want to use e, but it contains
          too much repetition -- 27 18 28 18 28 46 -- for me
          to feel statistically comfortable.  Call me paranoid.)
    // bsPutLong48(0x177245385090L);
    bsPutInt32(streamCRC)
    bsFinishedWithStream()
    }

    public func hbAssignCodes(code: Array<Int64>, length: Array<Int8>, minLen: Int64, maxLen: Int64, alphaSize: Int64) {
    let vec: Int64 = 0
    for (n in 0..= maxLen) {
        for (i in 0..alphaSize) {
            if ((length[i] & 0xFF) == n) {
                code[i] = vec++
            }
        }
        vec <<= 1
    }
    }

    public func bsFinishedWithStream() {
    if (bsLivePos < 32)        {
            bsStream.write(bsBuff >>> 24) {
        ;
            bsBuff = 0;
            bsLivePos = 32
    }
    }

    public func bsPutBit(v: Int64) {
    --bsLivePos
    bsBuff |= v << bsLivePos
    if (bsLivePos <= 24)        {
            bsStream.write(bsBuff >>> 24) {
        ;
            bsBuff <<= 8;
            bsLivePos += 8
    }
    }

    public func bsPutBits(n: Int64, v: Int64) {
    //        assert 1 <= n && n <= 24;
    bsLivePos -= n
    bsBuff |= v << bsLivePos
    while (bsLivePos <= 24)        {
            bsStream.write(bsBuff >>> 24) {
        bsBuff <<= 8
        bsLivePos += 8
    }
    }

    public func bsPutBitsSmall(n: Int64, v: Int64) {
    //        assert 1 <= n && n <= 8;
    bsLivePos -= n
    bsBuff |= v << bsLivePos
    if (bsLivePos <= 24)        {
            bsStream.write(bsBuff >>> 24) {
        ;
            bsBuff <<= 8;
            bsLivePos += 8
    }
    }

    public func bsPutInt32(u: Int64) {
    bsPutBits(16, u >>> 16)
    bsPutBits(16, u & 0xFFFF)
    }

    public func bsPutLong48(u: Int64) {
    bsPutBits(24, (int)(u >>> 24) & 0xFFFFFF)
    bsPutBits(24, (int)u & 0xFFFFFF)
    }

    public func sendMTFValues() {
    int v, t, i, j, bt, bc, iter
    let alphaSize: Int64 = nInUse + 2
    // Decide how many coding tables to use
    to use */        if (nMTF <= 0)        {
            throw new IllegalStateException();
        }
    var nGroups: Int64
    if (nMTF < 200) {
        nGroups = 2
    }
    else if (nMTF < 600)        {
            nGroups = 3;
        }
    else if (nMTF < 1200)        {
            nGroups = 4;
        }
    else if (nMTF < 2400)        {
            nGroups = 5;
        }
    else        {
            nGroups = 6;
        }
    byte[][] len = new byte[nGroups][alphaSize]
    while (t < nGroups) {
        len[t].fill((byte)GREATER_ICOST)
        t++
    }
    // Generate an initial set of coding tables
    tables */        {
            int nPart = nGroups;
            int remF = nMTF;
            int ge = -1;
            while (nPart > 0)
            {
                int gs = ge + 1;
                int aFreq = 0, tFreq = remF / nPart;
                while (aFreq < tFreq && ge < alphaSize - 1)
                {
                    ge++;
                    aFreq += mtfFreq[ge];
                }

                if (ge > gs && nPart != nGroups && nPart != 1
                    && ((nGroups - nPart) % 2 == 1))
                {
                    aFreq -= mtfFreq[ge];
                    ge--;
                }

                byte[] len_np = len[nPart - 1];
                for (v = 0; v < alphaSize; v++)
                {
                    if (v >= gs && v <= ge)
                    {
                        len_np[v] = LESSER_ICOST;
                    }
                    else
                    {
                        len_np[v] = GREATER_ICOST;
                    }
                }

                nPart--;
                remF -= aFreq;
            }
        }
    int[][] rfreq = new int[N_GROUPS][MAX_ALPHA_SIZE]
    let fave: Array<Int64> = Array<Int64>(N_GROUPS)
    let cost: Array<Int16> = Array<Int16>(N_GROUPS)
    // Iterate up to N_ITERS times to improve the tables.
    e tables.        int nSelectors = 0
    while (iter < N_ITERS) {
        while (t < nGroups) {
            fave[t] = 0
            let rfreq_t: Array<Int64> = rfreq[t]
            while (v < alphaSize) {
                rfreq_t[v] = 0
                v++
            }
            t++
        }
        nSelectors = 0
        let gs: Int64 = 0
        while (gs < nMTF)            {
                /* Set group start & end marks. */

                /*
                 * Calculate the cost of this group as coded by each of the coding tables.
                 */

                int ge = min(gs + G_SIZE - 1, nMTF - 1);

                if (nGroups == 6)
                {
                    byte[] len_0 = len[0], len_1 = len[1], len_2 = len[2], len_3 = len[3], len_4 = len[4], len_5 = len[5];
                    short cost0 = 0, cost1 = 0, cost2 = 0, cost3 = 0, cost4 = 0, cost5 = 0;

                    for (i = gs; i <= ge; i++)
                    {
                        int icv = szptr[i];
                        cost0 += len_0[icv] & 0xFF;
                        cost1 += len_1[icv] & 0xFF;
                        cost2 += len_2[icv] & 0xFF;
                        cost3 += len_3[icv] & 0xFF;
                        cost4 += len_4[icv] & 0xFF;
                        cost5 += len_5[icv] & 0xFF;
                    }

                    cost[0] = cost0;
                    cost[1] = cost1;
                    cost[2] = cost2;
                    cost[3] = cost3;
                    cost[4] = cost4;
                    cost[5] = cost5;
                }
                else
                {
                    for (t = 0; t < nGroups; t++)
                    {
                        cost[t] = 0;
                    }

                    for (i = gs; i <= ge; i++)
                    {
                        int icv = szptr[i];
                        for (t = 0; t < nGroups; t++)
                        {
                            cost[t] += len[t][icv] & 0xFF;
                        }
                    }
                }

                /*
                  Find the coding table which is best for this group,
                  and record its identity in the selector table.
                */
                bc = cost[0];
                bt = 0;
                for (t = 1; t < nGroups; t++)
                {
                    short cost_t = cost[t];
                    if (cost_t < bc)
                    {
                        bc = cost_t;
                        bt = t;
                    }
                }
                fave[bt]++;
                selectors[nSelectors] = (byte)bt;
                nSelectors++;

                /*
                  Increment the symbol frequencies for the selected table.
                */
                int[] rfreq_bt = rfreq[bt];
                for (i = gs; i <= ge; i++) {
            rfreq_bt[szptr[i]]++
            }

                gs = ge + 1
        }
        // Recompute the tables based on the accumulated frequencies.
        // for (t = 0; t < nGroups; t++)            {
                hbMakeCodeLengths(len[t], rfreq[t], alphaSize, MAX_CODE_LEN_GEN);
            }
        iter++
    }
    if (nGroups >= 8 || nGroups > N_GROUPS)        {
            throw new IllegalStateException() {
    }
    if (nSelectors >= 32768 || nSelectors > BZip2Constants.MAX_SELECTORS)        {
            throw new IllegalStateException() {
    }
    int[][] code = new int[nGroups][alphaSize]
    // Assign actual codes for the tables.
    tables. */        for (t = 0; t < nGroups; t++)        {
            int maxLen = 0, minLen = 32;
            byte[] len_t = len[t];
            for (i = 0; i < alphaSize; i++)
            {
                int lti = len_t[i] & 0xFF;
                maxLen = max(maxLen, lti);
                minLen = min(minLen, lti);
            }
            if (minLen < 1 | maxLen > MAX_CODE_LEN_GEN)
            {
                throw new IllegalStateException();
            }
            hbAssignCodes(code[t], len_t, minLen, maxLen, alphaSize);
        }
    // Transmit the mapping table.
    table. */        {
            boolean[] inUse16 = new boolean[16];
            for (i = 0; i < 16; i++)
            {
                inUse16[i] = false;
                int i16 = i * 16;
                for (j = 0; j < 16; j++)
                {
                    if (inUse[i16 + j])
                    {
                        inUse16[i] = true;
                        break;
                    }
                }
            }

            for (i = 0; i < 16; i++)
            {
                bsPutBit(inUse16[i] ? 1 : 0);
            }

            for (i = 0; i < 16; i++)
            {
                if (inUse16[i])
                {
                    int i16 = i * 16;
                    for (j = 0; j < 16; j++)
                    {
                        bsPutBit(inUse[i16 + j] ? 1 : 0);
                    }
                }
            }
        }
    // Now the selectors.
    ectors. */        bsPutBitsSmall(3, nGroups)
    bsPutBits(15, nSelectors)
    {
            int mtfSelectors = 0x00654321;

            for (i = 0; i < nSelectors; i++)
            {
                // Compute MTF value for the selector.
                int ll_i = selectors[i] & 0xFF;
                int bitPos = ll_i << 2;
                int mtfSelector = (mtfSelectors >>> bitPos) & 0xF;

                if (mtfSelector != 1)
                {
                    int mtfIncMask = (0x00888888 - mtfSelectors + 0x00111111 * mtfSelector) & 0x00888888;
                    mtfSelectors = mtfSelectors - (mtfSelector << bitPos) + (mtfIncMask >>> 3);
                }

                bsPutBitsSmall(mtfSelector, (1 << mtfSelector) - 2);
            }
        }
    // Now the coding tables.
    tables. */        for (t = 0; t < nGroups; t++)        {
            byte[] len_t = len[t];
            int curr = len_t[0] & 0xFF;
            bsPutBitsSmall(6, curr << 1);
            for (i = 1; i < alphaSize; i++)
            {
                int lti = len_t[i] & 0xFF;
                while (curr < lti)
                {
                    bsPutBitsSmall(2, 2);
                    curr++; /* 10 */
                }
                while (curr > lti)
                {
                    bsPutBitsSmall(2, 3);
                    curr--; /* 11 */
                }
                bsPutBit(0);
            }
        }
    // And finally, the block data proper
    proper */        {
            int selCtr = 0;
            int gs = 0;
            while (gs < nMTF)
            {
                int ge = min(gs + G_SIZE - 1, nMTF - 1);

                int selector_selCtr = selectors[selCtr] & 0xFF;
                byte[] len_selCtr = len[selector_selCtr];
                int[] code_selCtr = code[selector_selCtr];

                for (i = gs; i <= ge; i++)
                {
                    int sfmap_i = szptr[i];
                    bsPutBits(len_selCtr[sfmap_i] & 0xFF, code_selCtr[sfmap_i]);
                }

                gs = ge + 1;
                selCtr++;
            }
            if (selCtr != nSelectors)
            {
                throw new IllegalStateException();
            }
        }
    }

    public func moveToFrontCodeAndSend() {
    bsPutBits(24, origPtr)
    generateMTFValues()
    sendMTFValues()
    }

    public func simpleSort(lo: Int64, hi: Int64, d: Int64) {
    int i, j, h, bigN, hp
    var v: Int64
    bigN = hi - lo + 1
    if (bigN < 2) {
        return
    }
    hp = 0
    while (INCS[hp] < bigN) {
        hp++
    }
    hp--
    while (hp--)        {
            h = INCS[hp]) {
        // copy 1
        if (i > hi) {
            break
        }
        v = zptr[i]
        j = i
        while (fullGtU(zptr[j - h] + d, v + d))                {
                    zptr[j] = zptr[j - h];
                    j = j - h;
                    if (j <= (lo + h - 1)) {
            break
            }
        }
        zptr[j] = v
        i++
        // copy 2
        // copy 2
        if (i > hi) {
            break
        }
        v = zptr[i]
        j = i
        while (fullGtU(zptr[j - h] + d, v + d))                {
                    zptr[j] = zptr[j - h];
                    j = j - h;
                    if (j <= (lo + h - 1)) {
            break
            }
        }
        zptr[j] = v
        i++
        // copy 3
        // copy 3
        if (i > hi) {
            break
        }
        v = zptr[i]
        j = i
        while (fullGtU(zptr[j - h] + d, v + d))                {
                    zptr[j] = zptr[j - h];
                    j = j - h;
                    if (j <= (lo + h - 1)) {
            break
            }
        }
        zptr[j] = v
        i++
        if (workDone > workLimit && firstAttempt) {
            return
        }
        }
        i = lo + h;
            while (true
    }
    }

    public func vswap(p1: Int64, p2: Int64, n: Int64) {
    while (--n >= 0) {
        let t1: Int64 = zptr[p1], t2 = zptr[p2]
        zptr[p1++] = t2
        zptr[p2++] = t1
    }
    }

    public func med3(a: Int64, b: Int64, c: Int64): Int64 {
    return (if(a > b) { (c < b ? b } else { (if(c > a) { a } else { (if(c)            : (c < a) { a } else { (if(c > b) { b } else { c) }) }) }) })
    }

    static public func pushStackElem(stack: Vector, stackCount: Int64, ll: Int64, hh: Int64, dd: Int64) {
    var stackElem: StackElem
    if (stackCount < stack.size)        {
            stackElem = (StackElem)stack.elementAt(stackCount) {
    }
    else        {
            stackElem = new StackElem();
            stack.addElement(stackElem);
        }
    stackElem.ll = ll
    stackElem.hh = hh
    stackElem.dd = dd
    }

    public func qSort3(loSt: Int64, hiSt: Int64, dSt: Int64) {
    int unLo, unHi, ltLo, gtHi, n, m
    let stack: Vector = blocksortStack
    let stackCount: Int64 = 0
    var stackElem: StackElem
    let lo: Int64 = loSt
    let hi: Int64 = hiSt
    let d: Int64 = dSt
    while ()        {
            if (hi - lo < SMALL_THRESH || d > DEPTH_THRESH)
            {
                simpleSort(lo, hi, d)) {
        )                {
                    return;
                }
        stackElem = (StackElem)stack.elementAt(--stackCount);                lo = stackElem.ll;                hi = stackElem.hh;                d = stackElem.dd;                continue;            }

            int d1 = d + 1;
            int med = med3(
                blockBytes[zptr[lo] + d1] & 0xFF,
                blockBytes[zptr[hi] + d1] & 0xFF,
                blockBytes[zptr[(lo + hi) >>> 1] + d1] & 0xFF);

            unLo = ltLo = lo;
            unHi = gtHi = hi;

            while (true)
            {                while (unLo <= unHi)                {
                    int zUnLo = zptr[unLo];
                    n = (blockBytes[zUnLo + d1] & 0xFF) - med;
                    if (n > 0)
                    {
                        break;
                    }
                    if (n == 0)
                    {
                        zptr[unLo] = zptr[ltLo];
                        zptr[ltLo++] = zUnLo;
                    }
                    unLo++;
                }                while (unLo <= unHi)                {
                    int zUnHi = zptr[unHi];
                    n = (blockBytes[zUnHi + d1] & 0xFF) - med;
                    if (n < 0)
                    {
                        break;
                    }
                    if (n == 0)
                    {
                        zptr[unHi] = zptr[gtHi];
                        zptr[gtHi--] = zUnHi;
                    }
                    unHi--;
                }
        if (unLo > unHi) {
            break
        }
        int temp = zptr[unLo];                zptr[unLo++] = zptr[unHi];                zptr[unHi--] = temp;            }

            if (gtHi < ltLo)
            {                d = d1;                continue;            }

            n = min(ltLo - lo, unLo - ltLo);
            vswap(lo, unLo - n, n);

            m = min(hi - gtHi, gtHi - unHi);
            vswap(unLo, hi - m + 1, m);

            n = lo + (unLo - ltLo);
            m = hi - (gtHi - unHi);

            pushStackElem(stack, stackCount++, lo, n - 1, d);
            pushStackElem(stack, stackCount++, n, m, d1);

            lo = m + 1
        if (stackCount < 1 || (workDone > workLimit && firstAttempt
    }
    }

    public func mainSort() {
    int i, j, ss, sb
    let runningOrder: Array<Int64> = Array<Int64>(256)
    let copy: Array<Int64> = Array<Int64>(256)
    let bigDone: Array<Bool> = Array<Bool>(256)
    int c1, c2
    // In the various block-sized structures, live data runs
          from 0 to last+NUM_OVERSHOOT_BYTES inclusive.  First,
          set up the overshoot area for block.
    // for (i = 0; i < NUM_OVERSHOOT_BYTES; i++)        {
            blockBytes[count + i + 1] = blockBytes[(i % count) + 1];
        }
    while (i <= count + NUM_OVERSHOOT_BYTES) {
        quadrantShorts[i] = 0
        i++
    }
    blockBytes[0] = blockBytes[count]
    if (count <= 4000)        {
            /*
              Use simpleSort(), since the full sorting mechanism
              has quite a large constant overhead.
            */
            for (i = 0; i < count; i++)
            {
                zptr[i] = i;
            }
            firstAttempt = false;
            workDone = workLimit = 0;
            simpleSort(0, count - 1, 0) {
    }
    else        {
            for (i = 0; i <= 255; i++)
            {
                bigDone[i] = false;
            }

            for (i = 0; i <= 65536; i++)
            {
                ftab[i] = 0;
            }

            c1 = blockBytes[0] & 0xFF;
            for (i = 0; i < count; i++)
            {
                c2 = blockBytes[i + 1] & 0xFF;
                ftab[(c1 << 8) + c2]++;
                c1 = c2;
            }

            for (i = 1; i <= 65536; i++)
            {
                ftab[i] += ftab[i - 1];
            }

            c1 = blockBytes[1] & 0xFF;
            for (i = 0; i < (count - 1); i++)
            {
                c2 = blockBytes[i + 2] & 0xFF;
                j = (c1 << 8) + c2;
                c1 = c2;
                ftab[j]--;
                zptr[ftab[j]] = i;
            }

            j = ((blockBytes[count] & 0xFF) << 8) + (blockBytes[1] & 0xFF);
            ftab[j]--;
            zptr[ftab[j]] = count - 1;

            /*
              Now ftab contains the first loc of every small bucket.
              Calculate the running order, from smallest to largest
              big bucket.
            */

            for (i = 0; i <= 255; i++)
            {
                runningOrder[i] = i;
            }

            {
                int vv;
                int h = 1;
                do
                {
                    h = 3 * h + 1;
                }
                while (h <= 256);
                do
                {
                    h = h / 3;
                    for (i = h; i <= 255; i++)
                    {
                        vv = runningOrder[i];
                        j = i;
                        while ((ftab[((runningOrder[j - h]) + 1) << 8]
                            - ftab[(runningOrder[j - h]) << 8]) >
                            (ftab[((vv) + 1) << 8] - ftab[(vv) << 8]))
                        {
                            runningOrder[j] = runningOrder[j - h];
                            j = j - h;
                            if (j <= (h - 1))
                            {
                                break;
                            }
                        }
                        runningOrder[j] = vv;
                    }
                }
                while (h != 1);
            }

            /*
              The main sorting loop.
            */
            for (i = 0; i <= 255; i++)
            {
                /*
                  Process big buckets, starting with the least full.
                */
                ss = runningOrder[i];

                /*
                  Complete the big bucket [ss] by quicksorting
                  any unsorted small buckets [ss, j].  Hopefully
                  previous pointer-scanning phases have already
                  completed many of the small buckets [ss, j], so
                  we don't have to sort them at all.
                */
                for (j = 0; j <= 255; j++)
                {
                    sb = (ss << 8) + j;
                    if (!((ftab[sb] & SETMASK) == SETMASK))
                    {
                        int lo = ftab[sb] & CLEARMASK;
                        int hi = (ftab[sb + 1] & CLEARMASK) - 1;
                        if (hi > lo)
                        {
                            qSort3(lo, hi, 2);
                            if (workDone > workLimit && firstAttempt)
                            {
                                return;
                            }
                        }
                        ftab[sb] |= SETMASK;
                    }
                }

                /*
                  The ss big bucket is now done.  Record this fact,
                  and update the quadrant descriptors.  Remember to
                  update quadrants in the overshoot area too, if
                  necessary.  The "if (i < 255)" test merely skips
                  this updating for the last bucket processed, since
                  updating for the last bucket is pointless.
                */
                bigDone[ss] = true;

                if (i < 255)
                {
                    int bbStart = ftab[ss << 8] & CLEARMASK;
                    int bbSize = (ftab[(ss + 1) << 8] & CLEARMASK) - bbStart;
                    int shifts = 0;

                    while ((bbSize >> shifts) > 65534)
                    {
                        shifts++;
                    }

                    for (j = 0; j < bbSize; j++)
                    {
                        int a2update = zptr[bbStart + j] + 1;
                        short qVal = (short)(j >> shifts);
                        quadrantShorts[a2update] = qVal;
                        if (a2update <= NUM_OVERSHOOT_BYTES)
                        {
                            quadrantShorts[a2update + count] = qVal;
                        }
                    }

                    if (!(((bbSize - 1) >> shifts) <= 65535))
                    {
                        throw new IllegalStateException();
                    }
                }

                /*
                  Now scan this big bucket so as to synthesise the
                  sorted order for small buckets [t, ss] for all t != ss.
                */
                for (j = 0; j <= 255; j++)
                {
                    copy[j] = ftab[(j << 8) + ss] & CLEARMASK;
                }

                for (j = ftab[ss << 8] & CLEARMASK;
                     j < (ftab[(ss + 1) << 8] & CLEARMASK); j++)
                {
                    c1 = blockBytes[zptr[j]] & 0xFF;
                    if (!bigDone[c1])
                    {
                        zptr[copy[c1]] = (zptr[j] == 0 ? count : zptr[j]) - 1;
                        copy[c1]++;
                    }
                }

                for (j = 0; j <= 255; j++)
                {
                    ftab[(j << 8) + ss] |= SETMASK;
                }
            }
        }
    }

    public func randomiseBlock() {
    for (i in 0..256) {
        inUse[i] = false
    }
    let rNToGo: Int64 = 0, rTPos = 0
    for (i in 0..= count) {
        if (rNToGo == 0) {
            rNToGo = R_NUMS[rTPos++];
                rTPos &= 0x1FF
        }
        rNToGo--
        (if(blockBytes[i] ^= rNToGo == 1) { 1 } else { 0 })
        inUse[blockBytes[i] & 0xFF] = true
    }
    }

    public func doReversibleTransformation() {
    workLimit = workFactor * (count - 1)
    workDone = 0
    blockRandomised = false
    firstAttempt = true
    mainSort()
    if (workDone > workLimit && firstAttempt)        {
            randomiseBlock();
            workLimit = workDone = 0;
            blockRandomised = true;
            firstAttempt = false;
            mainSort() {
    }
    origPtr = -1
    for (i in 0..count) {
        if (zptr[i] == 0) {
            origPtr = i;
                break
        }
    }
    if (origPtr == -1)        {
            throw new IllegalStateException() {
    }
    }

    public func fullGtU(i1: Int64, i2: Int64): Bool {
    int c1, c2
    c1 = blockBytes[++i1] & 0xFF
    c2 = blockBytes[++i2] & 0xFF
    if (c1 != c2) {
        return c1 > c2
    }
    c1 = blockBytes[++i1] & 0xFF
    c2 = blockBytes[++i2] & 0xFF
    if (c1 != c2) {
        return c1 > c2
    }
    c1 = blockBytes[++i1] & 0xFF
    c2 = blockBytes[++i2] & 0xFF
    if (c1 != c2) {
        return c1 > c2
    }
    c1 = blockBytes[++i1] & 0xFF
    c2 = blockBytes[++i2] & 0xFF
    if (c1 != c2) {
        return c1 > c2
    }
    c1 = blockBytes[++i1] & 0xFF
    c2 = blockBytes[++i2] & 0xFF
    if (c1 != c2) {
        return c1 > c2
    }
    c1 = blockBytes[++i1] & 0xFF
    c2 = blockBytes[++i2] & 0xFF
    if (c1 != c2) {
        return c1 > c2
    }
    let k: Int64 = count
    int s1, s2
    while (true) {
        c1 = blockBytes[++i1] & 0xFF
        c2 = blockBytes[++i2] & 0xFF
        if (c1 != c2) {
            return c1 > c2
        }
        s1 = quadrantShorts[i1] & 0xFFFF
        s2 = quadrantShorts[i2] & 0xFFFF
        if (s1 != s2) {
            return s1 > s2
        }
        c1 = blockBytes[++i1] & 0xFF
        c2 = blockBytes[++i2] & 0xFF
        if (c1 != c2) {
            return c1 > c2
        }
        s1 = quadrantShorts[i1] & 0xFFFF
        s2 = quadrantShorts[i2] & 0xFFFF
        if (s1 != s2) {
            return s1 > s2
        }
        c1 = blockBytes[++i1] & 0xFF
        c2 = blockBytes[++i2] & 0xFF
        if (c1 != c2) {
            return c1 > c2
        }
        s1 = quadrantShorts[i1] & 0xFFFF
        s2 = quadrantShorts[i2] & 0xFFFF
        if (s1 != s2) {
            return s1 > s2
        }
        c1 = blockBytes[++i1] & 0xFF
        c2 = blockBytes[++i2] & 0xFF
        if (c1 != c2) {
            return c1 > c2
        }
        s1 = quadrantShorts[i1] & 0xFFFF
        s2 = quadrantShorts[i2] & 0xFFFF
        if (s1 != s2) {
            return s1 > s2
        }
        if (i1 >= count) {
            i1 -= count
        }
        if (i2 >= count) {
            i2 -= count
        }
        k -= 4
        workDone++
        if (!(k >= 0)) {
            break
        }
    }
    return false
    }

    public func generateMTFValues() {
    var i: Int64
    nInUse = 0
    let yy: Array<Int8> = Array<Int8>(256)
    while (i < 256) {
        if (inUse[i])            {
                yy[nInUse++] = (byte) {
            i
        }
        i++
    }
    let EOB: Int64 = nInUse + 1
    while (i <= EOB) {
        mtfFreq[i] = 0
        i++
    }
    let wr: Int64 = 0, zPend = 0
    while (i < count) {
        let blockByte: Int8 = blockBytes[zptr[i]]
        let tmp: Int8 = yy[0]
        if (blockByte == tmp) {
            zPend++;
                continue
        }
        let sym: Int64 = 1
        while (true) {
            let tmp2: Int8 = tmp
            tmp = yy[sym]
            yy[sym++] = tmp2
            if (!(blockByte != tmp)) {
                break
            }
        }
        yy[0] = tmp
        while (zPend > 0) {
            // RUNA or RUNB
            let run: Int64 = --zPend & 1
            szptr[wr++] = run
            mtfFreq[run]++
            zPend >>>= 1
        }
        szptr[wr++] = sym
        mtfFreq[sym]++
        // RUNA or RUNB
        }        while (zPend > 0)        {RUNA or RUNB            int run = --zPend & 1
        szptr[wr++] = run
        mtfFreq[run]++
        zPend >>>= 1
        i++
    }
    szptr[wr++] = EOB
    mtfFreq[EOB]++
    nMTF = wr
    }

}