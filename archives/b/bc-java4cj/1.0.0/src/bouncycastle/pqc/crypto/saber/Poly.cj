// Poly.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.saber.Poly
// 模块: bouncycastle::pqc::crypto::saber

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHAKEDigest

class Poly {

    public func GenMatrix(A: Array<Array<Array<Int16>>>, seed: Array<Int8>) {
    let buf: Array<Int8> = Array<Int8>(SABER_L * engine.getSABER_POLYVECBYTES())
    var i: Int64
    engine.symmetric.prf(buf, seed, engine.getSABER_SEEDBYTES(), buf.size)
    while (i < SABER_L) {
        utils.BS2POLVECq(buf, i * engine.getSABER_POLYVECBYTES(), A[i])
        i++
    }
    }

    public func GenSecret(s: Array<Array<Int16>>, seed: Array<Int8>) {
    let buf: Array<Int8> = Array<Int8>(SABER_L * engine.getSABER_POLYCOINBYTES())
    var i: Int64
    engine.symmetric.prf(buf, seed, engine.getSABER_NOISE_SEEDBYTES(), buf.size)
    while (i < SABER_L) {
        if (!engine.usingEffectiveMasking)            {
                cbd(s[i], buf, i * engine.getSABER_POLYCOINBYTES()) {
        }
        else            {
                for(int j = 0; j<SABER_N/4; j++)
                {
                    s[i][4*j] = (short) ((((buf[j + i * engine.getSABER_POLYCOINBYTES()]) & 0x03) ^ 2) - 2);
                    s[i][4*j+1] = (short) ((((buf[j + i * engine.getSABER_POLYCOINBYTES()] >>> 2) & 0x03)  ^ 2) - 2);
                    s[i][4*j+2] = (short) ((((buf[j + i * engine.getSABER_POLYCOINBYTES()] >>> 4) & 0x03)  ^ 2) - 2);
                    s[i][4*j+3] = (short) ((((buf[j + i * engine.getSABER_POLYCOINBYTES()] >>> 6) & 0x03)  ^ 2) - 2);
                }
            }
        i++
    }
    }

    public func load_littleendian(x: Array<Int8>, offset: Int64, bytes: Int64): Int64 {
    var i: Int64
    let r: Int64 = (x[offset + 0] & 0xff)
    while (i < bytes) {
        r |= ((long) (x[offset + i] & 0xff)) << (8 * i)
        i++
    }
    return r
    }

    public func cbd(s: Array<Int16>, buf: Array<Int8>, offset: Int64) {
    let a: Array<Int64> = Array<Int64>(4)
    int i, j
    if (engine.getSABER_MU() == 6)        {
            int t, d;
            for (i = 0; i < SABER_N / 4; i++)
            {
                t = (int) load_littleendian(buf, offset + 3 * i, 3);
                d = 0;
                for (j = 0; j < 3; j++)
                    d += (t >> j) & 0x249249;

                a[0] = d & 0x7;
                b[0] = (d >>> 3) & 0x7;
                a[1] = (d >>> 6) & 0x7;
                b[1] = (d >>> 9) & 0x7;
                a[2] = (d >>> 12) & 0x7;
                b[2] = (d >>> 15) & 0x7;
                a[3] = (d >>> 18) & 0x7;
                b[3] = (d >>> 21);

                s[4 * i + 0] = (short) (a[0] - b[0]);
                s[4 * i + 1] = (short) (a[1] - b[1]);
                s[4 * i + 2] = (short) (a[2] - b[2]);
                s[4 * i + 3] = (short) (a[3] - b[3]) {
        ;
            }
    }
    else if (engine.getSABER_MU() == 8)        {
            int t, d;
            for (i = 0; i < SABER_N / 4; i++)
            {

                t = (int) load_littleendian(buf, offset + 4 * i, 4);
                d = 0;
                for (j = 0; j < 4; j++)
                    d += (t >>> j) & 0x11111111;

                a[0] = d & 0xf;
                b[0] = (d >>> 4) & 0xf;
                a[1] = (d >>> 8) & 0xf;
                b[1] = (d >>> 12) & 0xf;
                a[2] = (d >>> 16) & 0xf;
                b[2] = (d >>> 20) & 0xf;
                a[3] = (d >>> 24) & 0xf;
                b[3] = (d >>> 28);

                s[4 * i + 0] = (short) (a[0] - b[0]);
                s[4 * i + 1] = (short) (a[1] - b[1]);
                s[4 * i + 2] = (short) (a[2] - b[2]);
                s[4 * i + 3] = (short) (a[3] - b[3]);
            }
        }
    else if (engine.getSABER_MU() == 10)        {
            long t, d;
            for (i = 0; i < SABER_N / 4; i++)
            {
                t = load_littleendian(buf, offset + 5 * i, 5);
                d = 0;
                for (j = 0; j < 5; j++)
                    d += (t >>> j) & 0x0842108421L;

                a[0] = (int) (d & 0x1f);
                b[0] = (int) ((d >>> 5) & 0x1f);
                a[1] = (int) ((d >>> 10) & 0x1f);
                b[1] = (int) ((d >>> 15) & 0x1f);
                a[2] = (int) ((d >>> 20) & 0x1f);
                b[2] = (int) ((d >>> 25) & 0x1f);
                a[3] = (int) ((d >>> 30) & 0x1f);
                b[3] = (int) (d >>> 35);

                s[4 * i + 0] = (short) (a[0] - b[0]);
                s[4 * i + 1] = (short) (a[1] - b[1]);
                s[4 * i + 2] = (short) (a[2] - b[2]);
                s[4 * i + 3] = (short) (a[3] - b[3]);
            }
        }
    }

    public func OVERFLOWING_MUL(x: Int64, y: Int64): Int16 {
    return (x * y).toInt16()
    }

    public func karatsuba_simple(a_1: Array<Int64>, b_1: Array<Int64>, result_final: Array<Int64>) {
    let d01: Array<Int64> = Array<Int64>(KARATSUBA_N / 2 - 1)
    let d0123: Array<Int64> = Array<Int64>(KARATSUBA_N / 2 - 1)
    let d23: Array<Int64> = Array<Int64>(KARATSUBA_N / 2 - 1)
    let result_d01: Array<Int64> = Array<Int64>(KARATSUBA_N - 1)
    int i, j
    int acc1, acc2, acc3, acc4, acc5, acc6, acc7, acc8, acc9, acc10
    while (i < KARATSUBA_N / 4) {
        acc1 = a_1[i]
        //a0
        acc2 = a_1[i + KARATSUBA_N / 4]
        //a1
        acc3 = a_1[i + 2 * KARATSUBA_N / 4]
        //a2
        acc4 = a_1[i + 3 * KARATSUBA_N / 4]
        //a3
        while (j < KARATSUBA_N / 4) {
            acc5 = b_1[j]
            //b0
            acc6 = b_1[j + KARATSUBA_N / 4]
            //b1
            result_final[i + j + 0 * KARATSUBA_N / 4] = (result_final[i + j + 0 * KARATSUBA_N / 4] + OVERFLOWING_MUL(acc1, acc5))
            result_final[i + j + 2 * KARATSUBA_N / 4] = (result_final[i + j + 2 * KARATSUBA_N / 4] + OVERFLOWING_MUL(acc2, acc6))
            acc7 = (acc5 + acc6)
            //b01
            acc8 = (acc1 + acc2)
            //a01
            d01[i + j] = (int) (d01[i + j] + (acc7 * (long) acc8))
            //--------------------------------------------------------
            ----------------                acc7 = b_1[j + 2 * KARATSUBA_N / 4]
            //b2
            acc8 = b_1[j + 3 * KARATSUBA_N / 4]
            //b3
            result_final[i + j + 4 * KARATSUBA_N / 4] =                        (result_final[i + j + 4 * KARATSUBA_N / 4] +                                OVERFLOWING_MUL(acc7, acc3))
            result_final[i + j + 6 * KARATSUBA_N / 4] =                        (result_final[i + j + 6 * KARATSUBA_N / 4] +                                OVERFLOWING_MUL(acc8, acc4))
            acc9 = (acc3 + acc4)
            acc10 = (acc7 + acc8)
            d23[i + j] = (d23[i + j] + OVERFLOWING_MUL(acc9, acc10))
            //--------------------------------------------------------
            ----------------                acc5 = (acc5 + acc7)
            //b02
            acc7 = (acc1 + acc3)
            //a02
            result_d01[i + j + 0 * KARATSUBA_N / 4] =                        (result_d01[i + j + 0 * KARATSUBA_N / 4] +                                OVERFLOWING_MUL(acc5, acc7))
            acc6 = (acc6 + acc8)
            //b13
            acc8 = (acc2 + acc4)
            result_d01[i + j + 2 * KARATSUBA_N / 4] =                        (result_d01[i + j + 2 * KARATSUBA_N / 4] +                                OVERFLOWING_MUL(acc6, acc8))
            acc5 = (acc5 + acc6)
            acc7 = (acc7 + acc8)
            d0123[i + j] = (d0123[i + j] + OVERFLOWING_MUL(acc5, acc7))
            j++
        }
        i++
    }
    // 2nd last stage
    ast stage        for (i = 0; i < KARATSUBA_N / 2 - 1; i++)        {
            d0123[i] = (d0123[i] - result_d01[i + 0 * KARATSUBA_N / 4] - result_d01[i + 2 * KARATSUBA_N / 4]);
            d01[i] = (d01[i] - result_final[i + 0 * KARATSUBA_N / 4] - result_final[i + 2 * KARATSUBA_N / 4]);
            d23[i] = (d23[i] - result_final[i + 4 * KARATSUBA_N / 4] - result_final[i + 6 * KARATSUBA_N / 4]);
        }
    while (i < KARATSUBA_N / 2 - 1) {
        result_d01[i + 1 * KARATSUBA_N / 4] = (result_d01[i + 1 * KARATSUBA_N / 4] + d0123[i])
        result_final[i + 1 * KARATSUBA_N / 4] = (result_final[i + 1 * KARATSUBA_N / 4] + d01[i])
        result_final[i + 5 * KARATSUBA_N / 4] = (result_final[i + 5 * KARATSUBA_N / 4] + d23[i])
        i++
    }
    // Last stage
    ast stage        for (i = 0; i < KARATSUBA_N - 1; i++)        {
            result_d01[i] = (result_d01[i] - result_final[i] - result_final[i + KARATSUBA_N]);
        }
    while (i < KARATSUBA_N - 1) {
        result_final[i + 1 * KARATSUBA_N / 2] = (result_final[i + 1 * KARATSUBA_N / 2] + result_d01[i])
        i++
    }
    }

    public func toom_cook_4way(a1: Array<Int16>, b1: Array<Int16>, result: Array<Int16>) {
    let inv3: Int64 = 43691, inv9 = 36409, inv15 = 61167
    let aw1: Array<Int64> = Array<Int64>(N_SB)
    let bw1: Array<Int64> = Array<Int64>(N_SB)
    let w1: Array<Int64> = Array<Int64>(N_SB_RES)
    int r0, r1, r2, r3, r4, r5, r6, r7
    var C: Array<Int16>
    C = result
    int i, j
    // EVALUATION
    VALUATION        for (j = 0; j < N_SB; ++j)        {
            r0 = a1[j];
            r1 = a1[j + N_SB];
            r2 = a1[j + N_SB * 2];
            r3 = a1[j + N_SB * 3];
            r4 = (short) (r0 + r2);
            r5 = (short) (r1 + r3);
            r6 = (short) (r4 + r5);
            r7 = (short) (r4 - r5);
            aw3[j] = r6;
            aw4[j] = r7;
            r4 = (short) (((r0 << 2) + r2) << 1);
            r5 = (short) ((r1 << 2) + r3);
            r6 = (short) (r4 + r5);
            r7 = (short) (r4 - r5);
            aw5[j] = r6;
            aw6[j] = r7;
            r4 = (short) ((r3 << 3) + (r2 << 2) + (r1 << 1) + r0);
            aw2[j] = r4;
            aw7[j] = r0;
            aw1[j] = r3;
        }
    while (j < N_SB) {
        r0 = b1[j]
        r1 = b1[j + N_SB]
        r2 = b1[j + N_SB * 2]
        r3 = b1[j + N_SB * 3]
        r4 = r0 + r2
        r5 = r1 + r3
        r6 = r4 + r5
        r7 = r4 - r5
        bw3[j] = r6
        bw4[j] = r7
        r4 = ((r0 << 2) + r2) << 1
        r5 = (r1 << 2) + r3
        r6 = r4 + r5
        r7 = r4 - r5
        bw5[j] = r6
        bw6[j] = r7
        r4 = ((r3 << 3) + (r2 << 2) + (r1 << 1) + r0)
        bw2[j] = r4
        bw7[j] = r0
        bw1[j] = r3
        ++j
    }
    // MULTIPLICATION
    PLICATION        karatsuba_simple(aw1, bw1, w1)
    karatsuba_simple(aw2, bw2, w2)
    karatsuba_simple(aw3, bw3, w3)
    karatsuba_simple(aw4, bw4, w4)
    karatsuba_simple(aw5, bw5, w5)
    karatsuba_simple(aw6, bw6, w6)
    karatsuba_simple(aw7, bw7, w7)
    // INTERPOLATION
    RPOLATION        for (i = 0; i < N_SB_RES; ++i)        {
            r0 = w1[i];
            r1 = w2[i];
            r2 = w3[i];
            r3 = w4[i];
            r4 = w5[i];
            r5 = w6[i];
            r6 = w7[i];


            r1 = r1 + r4;
            r5 = (r5 - r4);
            r3 = ((r3 & 0xffff) - (r2 & 0xffff)) >>> 1;
            r4 = (r4 - r0);
            r4 = (r4 - (r6 << 6));
            r4 = ((r4 << 1) + r5);
            r2 = (r2 + r3);
            r1 = (r1 - (r2 << 6) - r2);
            r2 = (r2 - r6);
            r2 = (r2 - r0);
            r1 = (r1 + 45 * r2);
            r4 = (((((r4 & 0xffff) - (r2 << 3)) * inv3)) >> 3);
            r5 = (r5 + r1);
            r1 = ((r1 & 0xffff) + ((r3 & 0xffff) << 4)) * inv9 >> 1;
            r3 = -(r3 + r1);
            r5 = ((30 * (r1 & 0xffff) - (r5 & 0xffff)) * inv15) >> 2;
            r2 = (r2 - r4);
            r1 = (r1 - r5);

            C[i] += (r6 & 0xffff);
            C[i + 64] += (r5 & 0xffff);
            C[i + 128] += (r4 & 0xffff);
            C[i + 192] += (r3 & 0xffff);
            C[i + 256] += (r2 & 0xffff);
            C[i + 320] += (r1 & 0xffff);
            C[i + 384] += (r0 & 0xffff);
        }
    }

    public func poly_mul_acc(a: Array<Int16>, b: Array<Int16>, res: Array<Int16>) {
    var i: Int64
    let c: Array<Int16> = Array<Int16>(2 * SABER_N)
    toom_cook_4way(a, b, c)
    // reduction
    duction */        for (i = SABER_N; i < 2 * SABER_N; i++)        {
            res[i - SABER_N] += (c[i - SABER_N] - c[i]);
        }
    }

    public func MatrixVectorMul(A: Array<Array<Array<Int16>>>, s: Array<Array<Int16>>, res: Array<Array<Int16>>, transpose: Int64) {
    int i, j
    while (i < SABER_L) {
        while (j < SABER_L) {
            if (transpose == 1)                {
                    poly_mul_acc(A[j][i], s[j], res[i]) {
            }
            else                {
                    poly_mul_acc(A[i][j], s[j], res[i]);
                }
            j++
        }
        i++
    }
    }

    public func InnerProd(b: Array<Array<Int16>>, s: Array<Array<Int16>>, res: Array<Int16>) {
    var j: Int64
    while (j < SABER_L) {
        poly_mul_acc(b[j], s[j], res)
        j++
    }
    }

}