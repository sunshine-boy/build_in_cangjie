// Field128.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.Field128
// 模块: bouncycastle::pqc::crypto::aimer

class Field128 {

    public func GF_sqr_s(c: Array<Int64>, a: Array<Int64>) {
    var t: Int64
    // Square the low 64 bits (a[0])
    s (a[0])        poly64_sqr_s(temp, 0, a[0])
    // Square the high 64 bits (a[1])
    ts (a[1])        poly64_sqr_s(temp, 2, a[1])
    // The reduction step for the field
    the field        t = temp[2] ^ ((temp[3] >>> 57) ^ (temp[3] >>> 62) ^ (temp[3] >>> 63))
    c[1] = reduce_high_word(temp[1], temp[3], t)
    c[0] = reduce_low_word(temp[0], t)
    }

    public func GF_mul_s(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    GF_mul(a, b)
    c[1] = reduce_high_word(temp[1], temp[3], t[0])
    c[0] = reduce_low_word(temp[0], t[0])
    }

    public func GF_mul_add_s(c: Array<Int64>, a: Array<Int64>, b: Array<Int64>) {
    GF_mul(a, b)
    c[1] ^= reduce_high_word(temp[1], temp[3], t[0])
    c[0] ^= reduce_low_word(temp[0], t[0])
    }

    public func GF_mul(a: Array<Int64>, b: Array<Int64>) {
    // Multiply high words: a[1] * b[1]
    ] * b[1]        poly64_mul_s(temp, 2, a[1], b[1])
    // Multiply low words: a[0] * b[0]
    ] * b[0]        poly64_mul_s(temp, 0, a[0], b[0])
    // Multiply (a[0] ^ a[1]) * (b[0] ^ b[1])
    // Karatsuba combination
    // Field reduction (for polynomial x^128 + x^7 + x^2 + x + 1)
    ^ b[1])        poly64_mul_s(t, 0, a[0] ^ a[1], b[0] ^ b[1]);mbination        temp[1] ^= t[0] ^ temp[0] ^ temp[2];        temp[2] = t[0] ^ t[1] ^ temp[0] ^ temp[1] ^ temp[3]; + x + 1)        t[0] = temp[2] ^ ((temp[3] >>> 57) ^ (temp[3] >>> 62) ^ (temp[3] >>> 63))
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
    // table_b = in ^ (0xb6), table_5 = in ^ (0xb5)
    // Compute in^0xb0 = in^(11*16) using squarings
    // Now multiply by in^6 to get in^(0xb6)
    // And multiply by in^5 to get in^(0xb5)
    // t1 = in ^ (0xb6b6)
    ^ 5) ^ 2        GF_sqr_s(table_a, table_5);  // (in^5)^2 = in^10= in ^ 11        GF_mul_s(table_b, table_a, in);  // in^10 * in = in^11= in ^ 13        GF_mul_s(table_d, table_b, table_d);  // in^11 * in^2 = in^13n ^ (0xb5)quarings        GF_sqr_s(t1, table_b);  // in^11 -> in^22        GF_sqr_s(t1, t1);       // in^22 -> in^44        GF_sqr_s(t1, t1);       // in^44 -> in^88        GF_sqr_s(t1, t1);       // in^88 -> in^176 (which is 0xb0 in decimal)n^(0xb6)        GF_mul_s(table_b, t1, table_6);  // in^0xb0 * in^6 = in^0xb6n^(0xb5)        GF_mul_s(table_5, t1, table_5);  // in^0xb0 * in^5 = in^0xb5 (0xb6b6)        GF_sqr_s(t1, table_b);  // in^0xb6 -> in^0x16c        for (int i = 1
    i < 8
    i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6b6 d)
    // t1 = in ^ (0xb6b6d 6)
    // t2 = in ^ (0xb6b6d6 d)
    // t1 = in ^ (0xb6b6d6d 6)
    // t1 = in ^ (0xb6b6d6d6 d)
    // t1 = in ^ (0xb6b6d6d6d a)
    // t1 = in ^ (0xb6b6d6d6da d)
    // t1 = in ^ (0xb6b6d6d6dad b5)
    GF_mul_s(t1, t1, table_b);  // multiply by in^0xb6 to get in^(0xb6b6)0xb6b6 d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);xb6b6d 6)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_6);b6b6d6 d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t2, t1, table_d);6b6d6d 6)        GF_sqr_s(t1, t2);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_6);b6d6d6 d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);6d6d6d a)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_a);d6d6da d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);d6dad b5)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6b6d6d6dadb5 b5)
    GF_mul_s(t1, t1, table_5);dadb5 b5)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6b6d6d6dadb5b5 b6)
    GF_mul_s(t1, t1, table_5);db5b5 b6)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6 b6b6d6d)
    GF_mul_s(t1, t1, table_b); b6b6d6d)        for (int i = 0; i < 28; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6b6b6d6d a)
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6b6b6d6da d)
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6b6b6d6dad a)
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6b6b6d6dada d)
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6b6b6d6dadad b5)
    GF_mul_s(t1, t1, t2);6b6d6d a)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_a);b6d6da d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);6d6dad a)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_a);d6dada d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);dadad b5)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6b6d6d6dadb5b5b6b6b6d6dadadb5 b5)
    GF_mul_s(t1, t1, table_5);dadb5 b5)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    GF_mul_s(out, t1, table_5)
    }

    public func GF_exp_invmer_e_2(out: Array<Int64>, in: Array<Int64>) {
    let t1: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let t2: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let t3: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_5: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_6: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_a: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_b: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    let table_d: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    // t1 = in ^ 4
    = in ^ 4        GF_sqr_s(table_d, in)
    GF_sqr_s(t1, table_d)
    // table_5 = in ^ 5
    = in ^ 5        GF_mul_s(table_5, t1, in)
    // table_6 = in ^ 6
    = in ^ 6        GF_mul_s(table_6, table_5, in)
    // table_a = in ^ 10 = (in ^ 5) ^ 2
    // table_b = in ^ 11
    // table_d = in ^ 13
    // t3 = in ^ (0xb6), table_b = in ^ (0xb5)
    // t2 = in ^ (0xb6 d)
    // t1 = in ^ (0xb6d b5)
    ^ 5) ^ 2        GF_sqr_s(table_a, table_5); in ^ 11        GF_mul_s(table_b, table_a, in); in ^ 13        GF_mul_s(table_d, table_b, table_d); ^ (0xb5)        GF_sqr_s(t1, table_b);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(table_b, t1, table_5);  // in^0xb5        GF_mul_s(t3, t1, table_6);       // in^0xb6 (0xb6 d)        GF_sqr_s(t1, t3);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t2, t1, table_d);  // in^0xb6d0xb6d b5)        GF_sqr_s(t1, t2);        for (int i = 1; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6db5 b6d)
    GF_mul_s(t1, t1, table_b);  // in^0xb6db56db5 b6d)        for (int i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6db5b6d a)
    // t1 = in ^ (0xb6db5b6da d)
    // t1 = in ^ (0xb6db5b6dad b6d)
    GF_mul_s(t1, t1, t2);  // in^0xb6db5b6ddb5b6d a)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_a);  // in^0xb6db5b6dab5b6da d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);  // in^0xb6db5b6dad6dad b6d)        for (int i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6db5b6dadb6d a)
    // t1 = in ^ (0xb6db5b6dadb6da d)
    // t1 = in ^ (0xb6db5b6dadb6dad b6d)
    GF_mul_s(t1, t1, t2);  // in^0xb6db5b6dadb6ddadb6d a)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_a);adb6da d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);6dad b6d)        for (int i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6db5b6dadb6dadb6d 6)
    // t1 = in ^ (0xb6db5b6dadb6dadb6d6 d)
    // t1 = in ^ (0xb6db5b6dadb6dadb6d6d b6d)
    GF_mul_s(t1, t1, t2);dadb6d 6)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_6);adb6d6 d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);6d6d b6d)        for (int i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6db5b6dadb6dadb6d6db6d 6)
    // t1 = in ^ (0xb6db5b6dadb6dadb6d6db6d6 d)
    // t1 = in ^ (0xb6db5b6dadb6dadb6d6db6d6d b6)
    GF_mul_s(t1, t1, t2);d6db6d 6)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_6);6db6d6 d)        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_sqr_s(t1, t1);        GF_mul_s(t1, t1, table_d);b6d6d b6)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    // t1 = in ^ (0xb6db5b6dadb6dadb6d6db6d6db6 b6d)
    GF_mul_s(t1, t1, t3);6db6 b6d)        for (int i = 0; i < 12; i++)        {
            GF_sqr_s(t1, t1);
        }
    // out = in ^ (0xb6db5b6dadb6dadb6d6db6d6db6b6d b5)
    GF_mul_s(t1, t1, t2);b6b6d b5)        for (int i = 0; i < 8; i++)        {
            GF_sqr_s(t1, t1);
        }
    GF_mul_s(out, t1, table_b)
    }

    public func GF_exp_mer_e_star(out: Array<Int64>, in: Array<Int64>) {
    let t1: Array<Int64> = Array<Int64>(AIM2_NUM_WORDS_FIELD)
    GF_sqr_s(t1, in)
    GF_mul_s(t1, t1, in)
    GF_sqr_s(t1, t1)
    GF_mul_s(out, t1, in)
    }

}