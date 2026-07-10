// BENES12.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.cmce.BENES12
// 模块: bouncycastle::crypto::kems::cmce

class BENES12 {

    public func apply_benes(r: Array<Int8>, bits: Array<Int8>, rev: Int64) {
    var i: Int64
    var cond_ptr: Int64
    int inc, low
    let bs: Array<Int64> = Array<Int64>(64)
    let cond: Array<Int64> = Array<Int64>(64)
    //
    //
    while (i < 64) {
        //DONE use Utils load8        {
//            bs[i] = Pack.littleEndianToLong(r, i*8);
            bs[i] = Utils.load8(r, i*8);
        i++
    }
    if (rev == 0) {
        inc = 256;
            cond_ptr = SYS_T*2+40
    }
    else        {
            inc = -256;
            cond_ptr = SYS_T*2+40 + (2*GFBITS-2)*256;
        }
    //
    //
    transpose_64x64(bs, bs)
    while (low <= 5) {
        while (i < 64) {
            //DONE use Utils load4            {
                cond[i] = Utils.load4(bits, cond_ptr + i*4);
//                cond[i] = Pack.littleEndianToInt(bits, cond_ptr + i*4) & 0xffffffffL;
            i++
        }
        transpose_64x64(cond, cond)
        layerBenes(bs, cond, low)
        cond_ptr += inc
        low++
    }
    transpose_64x64(bs, bs)
    while (low <= 5) {
        while (i < 32) {
            //DONE use Utils load8            {
                cond[i] = Utils.load8(bits, cond_ptr + i*8);
//                cond[i] = Pack.littleEndianToLong(bits, cond_ptr + i*8);
            i++
        }
        layerBenes(bs, cond, low)
        cond_ptr += inc
        low++
    }
    while (low >= 0) {
        while (i < 32) {
            //DONE use Utils load8            {
                cond[i] = Utils.load8(bits, cond_ptr + i*8);
//                cond[i] = Pack.littleEndianToLong(bits, cond_ptr + i*8);
            i++
        }
        layerBenes(bs, cond, low)
        cond_ptr += inc
        low--
    }
    transpose_64x64(bs, bs)
    while (low >= 0) {
        while (i < 64) {
            //DONE use Utils load4            {
                cond[i] = Utils.load4(bits, cond_ptr + i*4);
//                cond[i] = Pack.littleEndianToInt(bits, cond_ptr + i*4) & 0xffffffffL;
            i++
        }
        transpose_64x64(cond, cond)
        layerBenes(bs, cond, low)
        cond_ptr += inc
        low--
    }
    transpose_64x64(bs, bs)
    //
    //
    while (i < 64) {
        //DONE use Utils store8        {
            Utils.store8(r,i*8, bs[i]);
//            byte[] temp = Pack.longToLittleEndian(bs[i]);
//            System.arraycopy(temp, 0, r, i * 8, 8);
        i++
    }
    }

    public func support_gen(s: Array<Int16>, c: Array<Int8>) {
    var a: Int16
    byte[][] L = new byte[GFBITS][(1 << GFBITS)/8]
    for (i in 0..GFBITS) {
        for (j in 0..(1 << GFBITS)/8) {
            L[i][j] = 0
        }
    }
    for (i in 0..(1 << GFBITS)) {
        //DONE change to Utils bitrev        {
            a = Utils.bitrev((short) i, GFBITS);
//            a = (short) (Utils.rev_bit((short) i) & 0x0fff); // casting to gf

            for(int j = 0; j < GFBITS; j++)
            {
                L[j][i/8] |=((a >> j) & 1) << (i%8);
            }
    }
    for (j in 0..GFBITS) {
        apply_benes(L[j], c, 0)
    }
    for (i in 0..SYS_N) {
        s[i] = 0
        var j = GFBITS-1
        while (j >= 0) {
            s[i] <<= 1
            s[i] |= (L[j][i/8] >> (i%8)) & 1
            j--
        }
    }
    }

}