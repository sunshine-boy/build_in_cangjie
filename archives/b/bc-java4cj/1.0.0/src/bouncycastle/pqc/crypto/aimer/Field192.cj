// Field192.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.Field192
// 模块: bouncycastle::pqc::crypto::aimer

class Field192 {

    public func GF_sqr_s(c: Array<Int64>, a: Array<Int64>) {
    var t: Int64
    // Square the low 64 bits (a[0])
    s (a[0])        poly64_sqr_s(temp, 0, a[0])
    // Square the high 64 bits (a[1])
    ts (a[1])        poly64_sqr_s(temp, 2, a[1])
    poly64_sqr_s(temp, 4, a[2])
    t = temp[3] ^ ((temp[5] >>> 57) ^ (temp[5] >>> 62) ^ (temp[5] >>> 63))
    c[2] = reduce_high_word(temp[2], temp[5], temp[4])
    c[1] = reduce_high_word(temp[1], temp[4], t)
    c[0] = reduce_low_word(temp[0], t)
    }

    public func GF_mul_s(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    let red: Int64 = GF_mul(a, b)
    c[2] = reduce_high_word(temp[2], temp[5], temp[4])
    c[1] = reduce_high_word(temp[1], temp[4], red)
    c[0] = reduce_low_word(temp[0], red)
    }

    public func GF_mul_add_s(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    let red: Int64 = GF_mul(a, b)
    c[2] ^= reduce_high_word(temp[2], temp[5], temp[4])
    c[1] ^= reduce_high_word(temp[1], temp[4], red)
    c[0] ^= reduce_low_word(temp[0], red)
    }

    public func GF_mul(a: Array<Int64>, b: Array<Int64>): Int64 {
    poly64_mul_s(t, 0, a[1], b[1])
    poly64_mul_s(mul, 0, a[0], b[0])
    temp[0] = mul[0]
    t[0] ^= mul[1]
    poly64_mul_s(mul, 0, a[2], b[2])
    temp[5] = mul[1]
    t[1] ^= mul[0]
    temp[1] = t[0] ^ temp[0]
    temp[2] = t[1] ^ temp[1]
    temp[4] = temp[5] ^ t[1]
    temp[3] = temp[4] ^ t[0]
    poly64_mul_s_add(temp, 1, a[0] ^ a[1], b[0] ^ b[1])
    poly64_mul_s_add(temp, 2, a[0] ^ a[2], b[0] ^ b[2])
    poly64_mul_s_add(temp, 3, a[1] ^ a[2], b[1] ^ b[2])
    return temp[3] ^ ((temp[5] >>> 57) ^ (temp[5] >>> 62) ^ (temp[5] >>> 63))
    }

    public func GF_exp_invmer_e_1(out: Array<Int64>, in: Array<Int64>) {
    let words: Int64 = AIM2_NUM_WORDS_FIELD
    let t1: Array<Int64> = Array<Int64>(words)
    let t2: Array<Int64> = Array<Int64>(words)
    let table_5: Array<Int64> = Array<Int64>(words)
    let table_6: Array<Int64> = Array<Int64>(words)
    let table_a: Array<Int64> = Array<Int64>(words)
    let table_b: Array<Int64> = Array<Int64>(words)
    let table_d: Array<Int64> = Array<Int64>(words)
    // t1 = in ^ 4
    = in ^ 4        GF_sqr_s(table_d, in)
    // table_d = in^2
    GF_sqr_s(t1, table_d)
    // t1 = (in^2)^2 = in^4
    // table_5 = in ^ 5
    = in ^ 5        GF_mul_s(table_5, t1, in)
    // in^4 * in = in^5
    // table_6 = in ^ 6
    = in ^ 6        GF_mul_s(table_6, table_5, in)
    // in^5 * in = in^6
    // table_a = in ^ 10 = (in ^ 5) ^ 2
    // table_b = in ^ 11
    // table_d = in ^ 13
    // t1 = in ^ (0xad)
    // t2 = in ^ (0xad 6), table_d = in ^ (0xad5)
    // t1 = in ^ (0xad6 b)
    // t1 = in ^ (0xad6b 5)
    // t1 = in ^ (0xad6b5 6)
    // t1 = in ^ (0xad6b56 b)
    // t1 = in ^ (0xad6b56b 5)
    // t1 = in ^ (0xad6b56b5 a)
    // t1 = in ^ (0xad6b56b5a b)
    // t1 = in ^ (0xad6b56b5ab 5)
    // table_d = in ^ (0xad6b56b5ab5 ad5)
    ^ 5) ^ 2        GF_sqr_s(table_a, table_5);  // (in^5)^2 = in^10= in ^ 11        GF_mul_s(table_b, table_a, in);  // in^10 * in = in^11= in ^ 13        GF_mul_s(table_d, table_b, table_d);  // in^11 * in^2 = in^13        int i;^ (0xad)        GF_sqr_s(t1, table_a);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);^ (0xad5)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t2, t1, table_6);        GF_mul_s(table_d, t1, table_5);(0xad6 b)        GF_sqr_s(t1, t2);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_b);0xad6b 5)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_5);xad6b5 6)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_6);ad6b56 b)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_b);d6b56b 5)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_5);6b56b5 a)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_a);b56b5a b)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_b);56b5ab 5)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_5);5ab5 ad5)        for (i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = n ^ (0xad6b56b5ab5ad5 ad6)
    GF_mul_s(table_d, t1, table_d);5ad5 ad6)        GF_sqr_s(t1, table_d);        for (i = 1; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xad6b56b5ab5ad5ad6 ad6b56b5ab5ad5)
    GF_mul_s(t1, t1, t2);b5ab5ad5)        for (i = 0; i < 56; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xad6b56b5ab5ad5ad6ad6b56b5ab5ad5 ad6)
    GF_mul_s(t1, t1, table_d);5ad5 ad6)        for (i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xad6b56b5ab5ad5ad6ad6b56b5ab5ad5ad6 ad6b56b5ab5ad5)
    GF_mul_s(t1, t1, t2);b5ab5ad5)        for (i = 0; i < 56; i++)        {
            GF_sqr_s(t1, t1);
        }
    GF_mul_s(out, t1, table_d)
    }

    public func GF_exp_invmer_e_2(out: Array<Int64>, in: Array<Int64>) {
    let words: Int64 = AIM2_NUM_WORDS_FIELD
    let t1: Array<Int64> = Array<Int64>(words)
    let t2: Array<Int64> = Array<Int64>(words)
    let table_6: Array<Int64> = Array<Int64>(words)
    let table_b: Array<Int64> = Array<Int64>(words)
    let table_d: Array<Int64> = Array<Int64>(words)
    // t1 = in ^ 4
    = in ^ 4        GF_sqr_s(table_d, in)
    GF_sqr_s(t1, table_d)
    let table_7: Array<Int64> = Array<Int64>(words)
    let table_e: Array<Int64> = Array<Int64>(words)
    var i: Int64
    // t1 = in ^ 3
    = in ^ 3        GF_sqr_s(table_d, in)
    GF_mul_s(t1, table_d, in)
    // table_6 = (in ^ 3) ^ 2
    // table_7 = in ^ 7
    // table_b = in ^ 11
    // table_d = in ^ 13
    // table_e = in ^ 14
    // table_b = in ^ (0xbb)
    // table_7 = in ^ (0x77), table_6 = in ^ (0x76)
    // t2 = in ^ (0xdd)
    // table_e = in ^ (0xee), table_d = in ^ (0xed)
    // t2 = in ^ (0xdd dd)
    ^ 3) ^ 2        GF_sqr_s(table_6, t1);= in ^ 7        GF_mul_s(table_7, table_6, in); in ^ 11        GF_sqr_s(table_b, table_d);        GF_mul_s(table_b, table_b, table_7); in ^ 13        GF_mul_s(table_d, table_6, table_7); in ^ 14        GF_sqr_s(table_e, table_7); ^ (0xbb)        GF_sqr_s(t1, table_b);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(table_b, t1, table_b); ^ (0x76)        GF_sqr_s(t1, table_7);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(table_6, t1, table_6);        GF_mul_s(table_7, t1, table_7); ^ (0xdd)        GF_sqr_s(t1, table_d);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t2, t1, table_d); ^ (0xed)        GF_sqr_s(t1, table_e);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(table_d, t1, table_d);        GF_mul_s(table_e, t1, table_e);(0xdd dd)        GF_sqr_s(t1, t2);        for (i = 1
    i < 8
    i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xdddd dddd)
    GF_mul_s(t2, t1, t2);ddd dddd)        GF_sqr_s(t1, t2);        for (i = 1; i < 16; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xdddddddd dddd)
    GF_mul_s(t1, t1, t2);ddd dddd)        for (i = 0; i < 16; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xdddddddddddd bb)
    GF_mul_s(t1, t1, t2);ddddd bb)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbb bb)
    GF_mul_s(t1, t1, table_b);dddbb bb)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbb bb)
    GF_mul_s(t1, t1, table_b);dbbbb bb)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbb bb)
    GF_mul_s(t1, t1, table_b);bbbbb bb)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbb bb)
    GF_mul_s(t1, t1, table_b);bbbbb bb)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbb bb)
    GF_mul_s(t1, t1, table_b);bbbbb bb)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb 77)
    GF_mul_s(t1, t1, table_b);bbbbb 77)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb77 77)
    GF_mul_s(t1, t1, table_7);bbb77 77)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb7777 77)
    GF_mul_s(t1, t1, table_7);b7777 77)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb777777 77)
    GF_mul_s(t1, t1, table_7);77777 77)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb77777777 77)
    GF_mul_s(t1, t1, table_7);77777 77)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb7777777777 76)
    GF_mul_s(t1, t1, table_7);77777 76)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb777777777776 ee)
    GF_mul_s(t1, t1, table_6);77776 ee)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb777777777776ee ee)
    GF_mul_s(t1, t1, table_e);776ee ee)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb777777777776eeee ee)
    GF_mul_s(t1, t1, table_e);6eeee ee)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb777777777776eeeeee ee)
    GF_mul_s(t1, t1, table_e);eeeee ee)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xddddddddddddbbbbbbbbbbbb777777777776eeeeeeee ee)
    GF_mul_s(t1, t1, table_e);eeeee ee)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // out = in ^ (0xddddddddddddbbbbbbbbbbbb777777777776eeeeeeeeee ed)
    GF_mul_s(t1, t1, table_e);eeeee ed)        for (i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    GF_mul_s(out, t1, table_d)
    }

    public func GF_exp_mer_e_star(out: Array<Int64>, in: Array<Int64>) {
    let t1: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let t2: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    GF_sqr_s(t1, in)
    // t2 = a ^ (2 ^ 2 - 1)
    // t1 = a ^ (2 ^ 3 - 1)
    // out = a ^ (2 ^ 5 - 1)
    ^ 2 - 1)        GF_mul_s(t2, t1, in); ^ 3 - 1)        GF_sqr_s(t1, t2);        GF_mul_s(t1, t1, in); ^ 5 - 1)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(out, t1, t2)
    }

}