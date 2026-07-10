// CBZip2InputStream.cj — 自动翻译
// 源: org.bouncycastle.apache.bzip2.CBZip2InputStream
// 模块: bouncycastle::apache::bzip2

use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::io

class has {

    public func close() {
    implClose(true)
    }

    public func read(): Int64 {
    if (streamEnd) {
        return -1
    }
    let result: Int64 = currentByte
    match (currentState)        {
        case RAND_PART_B_STATE:
            setupRandPartB();
            break;
        case RAND_PART_C_STATE:
            setupRandPartC();
            break;
        case NO_RAND_PART_B_STATE:
            setupNoRandPartB();
            break;
        case NO_RAND_PART_C_STATE:
            setupNoRandPartC();
            break;
        default:
            throw new IllegalStateException() {
    }
    return result
    }

    public func beginBlock() {
    let magic48: Int64 = bsGetLong48()
    if (magic48 != 0x314159265359L)        {
            if (magic48 != 0x177245385090L)
            {
                throw new IOException("Block header error");
            }

            expectedStreamCRC = bsGetInt32();
            if (expectedStreamCRC != streamCRC)
            {
                throw new IOException("Stream CRC error") {
        ;
            }

            // TODO If not a LeaveOpen stream, should we check that we are at the end of stream here?
            streamEnd = true;
            return
    }
    expectedBlockCRC = bsGetInt32()
    let blockRandomised: Bool = bsGetBit() == 1
    getAndMoveToFrontDecode()
    blockCRC.initialise()
    let cftab: Array<Int64> = Array<Int64>(257)
    {
            cftab[0] = 0;
            int accum = 0;
            for (i = 0; i < 256; ++i)
            {
                accum += unzftab[i];
                cftab[i + 1] = accum;
            }
            if (accum != (last + 1))
            {
                throw new IllegalStateException();
            }
        }
    while (i <= last) {
        let ch: Int64 = ll8[i] & 0xFF
        tt[cftab[ch]++] = i
        i++
    }
    tPos = tt[origPtr]
    count = 0
    i2 = 0
    ch2 = 256
    // not a char and not EOF
    if (blockRandomised)        {
            rNToGo = 0;
            rTPos = 0;
            setupRandPartA() {
    }
    else        {
            setupNoRandPartA();
        }
    }

    public func endBlock() {
    let blockFinalCRC: Int64 = blockCRC.getFinal()
    if (expectedBlockCRC != blockFinalCRC)        {
            throw new IOException("Block CRC error") {
    }
    streamCRC = Integers.rotateLeft(streamCRC, 1) ^ blockFinalCRC
    }

    public func implClose(closeInput: Bool) {
    if (this.bsStream != null)        {
            if (closeInput)
            {
                this.bsStream.close() {
        ;
            }

            this.bsStream = null
    }
    }

    public func bsGetBit(): Int64 {
    if (bsLive == 0)        {
            bsBuff = requireByte() {
        ;
            bsLive = 7;
            return bsBuff >>> 7
    }
    --bsLive
    return (bsBuff >>> bsLive) & 1
    }

    public func bsGetBits(n: Int64): Int64 {
    //        assert 1 <= n && n <= 24;
    while (bsLive < n)        {
            bsBuff = (bsBuff << 8) | requireByte() {
        bsLive += 8
    }
    bsLive -= n
    return (bsBuff >>> bsLive) & ((1 << n) - 1)
    }

    public func bsGetBitsSmall(n: Int64): Int64 {
    //        assert 1 <= n && n <= 8;
    if (bsLive < n)        {
            bsBuff = (bsBuff << 8) | requireByte() {
        ;
            bsLive += 8
    }
    bsLive -= n
    return (bsBuff >>> bsLive) & ((1 << n) - 1)
    }

    public func bsGetInt32(): Int64 {
    let u: Int64 = bsGetBits(16) << 16
    return u | bsGetBits(16)
    }

    public func bsGetLong48(): Int64 {
    let u: Int64 = bsGetBits(24) << 24.toInt64()
    return u | (long)bsGetBits(24)
    }

    public func hbCreateDecodeTables(limit: Array<Int64>, base: Array<Int64>, perm: Array<Int64>, length: Array<Int8>, minLen: Int64, maxLen: Int64, alphaSize: Int64) {
    base.fill(0)
    limit.fill(0)
    let pp: Int64 = 0, baseVal = 0
    for (i in 0..= maxLen) {
        for (j in 0..alphaSize) {
            if ((length[j] & 0xFF) == i) {
                perm[pp++] = j
            }
        }
        base[i] = baseVal
        limit[i] = baseVal + pp
        baseVal += baseVal + pp
    }
    }

    public func recvDecodingTables(): Int64 {
    int i, j
    nInUse = 0
    // Receive the mapping table
    g table */        int inUse16 = bsGetBits(16)
    while (i < 16) {
        if ((inUse16 & (0x8000 >>> i)) != 0)            {
                int inUse = bsGetBits(16);

                int i16 = i * 16;
                for (j = 0; j < 16; ++j)
                {
                    if ((inUse & (0x8000 >>> j)) != 0)
                    {
                        seqToUnseq[nInUse++] = (byte)(i16 + j) {
            ;
                    }
                }
        }
        ++i
    }
    if (nInUse < 1)        {
            throw new IllegalStateException() {
    }
    let alphaSize: Int64 = nInUse + 2
    // Now the selectors
    lectors */        int nGroups = bsGetBitsSmall(3)
    if (nGroups < 2 || nGroups > N_GROUPS)        {
            throw new IllegalStateException() {
    }
    let nSelectors: Int64 = bsGetBits(15)
    if (nSelectors < 1)        {
            throw new IllegalStateException() {
    }
    let mtfGroups: Int64 = 0x00543210
    while (i < nSelectors) {
        let mtfSelector: Int64 = 0
        while (bsGetBit() == 1)            {
                if (++mtfSelector >= nGroups)
                {
                    throw new IllegalStateException() {
            }
        }
        // Ignore declared selectors in excess of the maximum usable number
        usable number            if (i >= MAX_SELECTORS)            {
                continue;
            }
        // Undo the MTF values for the selector.
        the selector.            switch (mtfSelector)            {
            case 0:
                break;
            case 1:
                mtfGroups = (mtfGroups >>>  4) & 0x00000F | (mtfGroups << 4) & 0x0000F0 | mtfGroups & 0xFFFF00;
                break;
            case 2:
                mtfGroups = (mtfGroups >>>  8) & 0x00000F | (mtfGroups << 4) & 0x000FF0 | mtfGroups & 0xFFF000;
                break;
            case 3:
                mtfGroups = (mtfGroups >>> 12) & 0x00000F | (mtfGroups << 4) & 0x00FFF0 | mtfGroups & 0xFF0000;
                break;
            case 4:
                mtfGroups = (mtfGroups >>> 16) & 0x00000F | (mtfGroups << 4) & 0x0FFFF0 | mtfGroups & 0xF00000;
                break;
            case 5:
                mtfGroups = (mtfGroups >>> 20) & 0x00000F | (mtfGroups << 4) & 0xFFFFF0;
                break;
            default:
                throw new IllegalStateException();
            }
        selectors[i] = (byte)(mtfGroups & 0xF)
        i++
    }
    let len_t: Array<Int8> = Array<Int8>(alphaSize)
    // Now the coding tables
    tables */        for (int t = 0; t < nGroups; t++)        {
            int maxLen = 0, minLen = 32;
            int curr = bsGetBitsSmall(5);
            if ((curr < 1) | (curr > MAX_CODE_LEN))
            {
                throw new IllegalStateException();
            }

            for (i = 0; i < alphaSize; i++)
            {
                int markerBit = bsGetBit();
                while (markerBit != 0)
                {
                    int nextTwoBits = bsGetBitsSmall(2);
                    curr += 1 - (nextTwoBits & 2);
                    if ((curr < 1) | (curr > MAX_CODE_LEN))
                    {
                        throw new IllegalStateException();
                    }
                    markerBit = nextTwoBits & 1;
                }

                len_t[i] = (byte)curr;
                maxLen = max(maxLen, curr);
                minLen = min(minLen, curr);
            }

            /* Create the Huffman decoding tables */
            hbCreateDecodeTables(limit[t], base[t], perm[t], len_t, minLen, maxLen, alphaSize);
            minLens[t] = minLen;
        }
    return nSelectors
    }

    public func getAndMoveToFrontDecode() {
    int i, j, nextSym
    let limitLast: Int64 = baseBlockSize * blockSize100k
    origPtr = bsGetBits(24)
    if (origPtr > 10 + limitLast)        {
            throw new IllegalStateException() {
    }
    let nSelectors: Int64 = recvDecodingTables()
    let alphaSize: Int64 = nInUse + 2
    let EOB: Int64 = nInUse + 1
    // Setting up the unzftab entries here is not strictly
          necessary, but it does save having to do it later
          in a separate pass, and so saves a block's worth of
          cache misses.
    // for (i = 0; i <= 255; i++)        {
            unzftab[i] = 0;
        }
    let yy: Array<Int8> = Array<Int8>(nInUse)
    while (i < nInUse) {
        yy[i] = seqToUnseq[i]
        ++i
    }
    last = -1
    let groupNo: Int64 = 0
    let groupPos: Int64 = G_SIZE - 1
    let groupSel: Int64 = selectors[groupNo] & 0xFF
    let groupMinLen: Int64 = minLens[groupSel]
    let groupLimits: Array<Int64> = limit[groupSel]
    let groupPerm: Array<Int64> = perm[groupSel]
    let groupBase: Array<Int64> = base[groupSel]
    {
            int zn = groupMinLen;
            int zvec = bsGetBits(groupMinLen);
            while (zvec >= groupLimits[zn])
            {
                if (++zn > MAX_CODE_LEN)
                {
                    throw new IllegalStateException();
                }
                zvec = (zvec << 1) | bsGetBit();
            }
            int permIndex = zvec - groupBase[zn];
            if (permIndex >= alphaSize)
            {
                throw new IllegalStateException();
            }
            nextSym = groupPerm[permIndex];
        }        while (nextSym != EOB)        {
//            if (nextSym == RUNA || nextSym == RUNB)
            if (nextSym <= RUNB)
            {
                int n = 1, s = 0;
                do
                {
                    if (n > 1024*1024)
                    {
                        throw new IllegalStateException();
                    }

                    s += n << nextSym;
                    n <<= 1;
                    {
                        if (groupPos == 0)
                        {
                            if (++groupNo >= nSelectors)
                            {
                                throw new IllegalStateException();
                            }
                            groupPos = G_SIZE;
                            groupSel = selectors[groupNo] & 0xFF;
                            groupMinLen = minLens[groupSel];
                            groupLimits = limit[groupSel];
                            groupPerm = perm[groupSel];
                            groupBase = base[groupSel];
                        }
                        groupPos--;

                        int zn = groupMinLen;
                        int zvec = bsGetBits(groupMinLen);
                        while (zvec >= groupLimits[zn])
                        {
                            if (++zn > MAX_CODE_LEN)
                            {
                                throw new IllegalStateException();
                            }
                            zvec = (zvec << 1) | bsGetBit();
                        }
                        int permIndex = zvec - groupBase[zn];
                        if (permIndex >= alphaSize)
                        {
                            throw new IllegalStateException();
                        }
                        nextSym = groupPerm[permIndex];
                    }
                }
//                while (nextSym == RUNA || nextSym == RUNB);
                while (nextSym <= RUNB);

                byte ch = yy[0];
                unzftab[ch & 0xFF] += s;

                if (last >= limitLast - s)
                {
                    throw new IllegalStateException("Block overrun");
                }

                while (--s >= 0)
                {
                    ll8[++last] = ch;
                }
                continue;
            }
            else
            {
                if (++last >= limitLast)
                {
                    throw new IllegalStateException("Block overrun");
                }

                byte tmp = yy[nextSym - 1];
                unzftab[tmp & 0xFF]++;
                ll8[last] = tmp;

                /*
                 * This loop is hammered during decompression, hence avoid native method call
                 * overhead of System.arraycopy for very small ranges to copy.
                 */
                if (nextSym <= 16)
                {
                    for (j = nextSym - 1; j > 0; --j)
                    {
                        yy[j] = yy[j - 1];
                    }
                }
                else
                {
                    Array::copyOf(yy,  nextSym - 1);
                }

                yy[0] = tmp;

                {
                    if (groupPos == 0)
                    {
                        if (++groupNo >= nSelectors)
                        {
                            throw new IllegalStateException();
                        }
                        groupPos = G_SIZE;
                        groupSel = selectors[groupNo] & 0xFF;
                        groupMinLen = minLens[groupSel];
                        groupLimits = limit[groupSel];
                        groupPerm = perm[groupSel];
                        groupBase = base[groupSel];
                    }
                    groupPos--;

                    int zn = groupMinLen;
                    int zvec = bsGetBits(groupMinLen);
                    while (zvec >= groupLimits[zn])
                    {
                        if (++zn > MAX_CODE_LEN)
                        {
                            throw new IllegalStateException();
                        }
                        zvec = (zvec << 1) | bsGetBit();
                    }
                    int permIndex = zvec - groupBase[zn];
                    if (permIndex >= alphaSize)
                    {
                        throw new IllegalStateException();
                    }
                    nextSym = groupPerm[permIndex];
                }
                continue;
            }
        }
    if (origPtr > last)        {
            throw new IllegalStateException() {
    }
    // Check unzftab entries are in range.
    in range.        {
            int nblock = last + 1;
            int check = 0;

            for (i = 0; i <= 255; i++)
            {
                int t = unzftab[i];
                check |= t;
                check |= nblock - t;
            }
            if (check < 0)
            {
                throw new IllegalStateException();
            }
        }
    }

    public func requireByte(): Int64 {
    let b: Int64 = bsStream.read()
    if (b < 0)        {
            throw new EOFException() {
    }
    return b & 0xFF
    }

    public func setupRandPartA() {
    if (i2 <= last)        {
            chPrev = ch2;
            ch2 = ll8[tPos] & 0xFF;
            tPos = tt[tPos];
            if (rNToGo == 0)
            {
                rNToGo = CBZip2OutputStream.R_NUMS[rTPos++];
                rTPos &= 0x1FF;
            }
            rNToGo--;
            ch2 ^= rNToGo == 1 ? 1 : 0;
            i2++;

            currentByte = ch2;
            currentState = RAND_PART_B_STATE;
            blockCRC.update(ch2) {
    }
    else        {
            endBlock();
            beginBlock();
        }
    }

    public func setupNoRandPartA() {
    if (i2 <= last)        {
            chPrev = ch2;
            ch2 = ll8[tPos] & 0xFF;
            tPos = tt[tPos];
            i2++;

            currentByte = ch2;
            currentState = NO_RAND_PART_B_STATE;
            blockCRC.update(ch2) {
    }
    else        {
            endBlock();
            beginBlock();
        }
    }

    public func setupRandPartB() {
    if (ch2 != chPrev)        {
            count = 1;
            setupRandPartA() {
    }
    else if (++count < 4)        {
            setupRandPartA();
        }
    else        {
            z = ll8[tPos] & 0xFF;
            tPos = tt[tPos];
            if (rNToGo == 0)
            {
                rNToGo = CBZip2OutputStream.R_NUMS[rTPos++];
                rTPos &= 0x1FF;
            }
            rNToGo--;
            z ^= rNToGo == 1 ? 1 : 0;
            j2 = 0;
            currentState = RAND_PART_C_STATE;
            setupRandPartC();
        }
    }

    public func setupNoRandPartB() {
    if (ch2 != chPrev)        {
            count = 1;
            setupNoRandPartA() {
    }
    else if (++count < 4)        {
            setupNoRandPartA();
        }
    else        {
            z = ll8[tPos] & 0xFF;
            tPos = tt[tPos];
            currentState = NO_RAND_PART_C_STATE;
            j2 = 0;
            setupNoRandPartC();
        }
    }

    public func setupRandPartC() {
    if (j2 < z)        {
            currentByte = ch2;
            blockCRC.update(ch2) {
        ;
            j2++
    }
    else        {
            i2++;
            count = 0;
            setupRandPartA();
        }
    }

    public func setupNoRandPartC() {
    if (j2 < z)        {
            currentByte = ch2;
            blockCRC.update(ch2) {
        ;
            j2++
    }
    else        {
            i2++;
            count = 0;
            setupNoRandPartA();
        }
    }

}