// CAST6Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.CAST6Engine
// 模块: bouncycastle::crypto::engines

class that {

    public func getAlgorithmName(): String {
    return "CAST6"
    }

    public func reset() {
    }

    public func getBlockSize(): Int64 {
    return BLOCK_SIZE
    }

    public func setKey(key: Array<Int8>) {
    let Cm: Int64 = 0x5a827999
    let Mm: Int64 = 0x6ed9eba1
    let Cr: Int64 = 19
    let Mr: Int64 = 17
    // * Determine the key size here, if required
         *
         * if keysize < 256 bytes, pad with 0
         *
         * Typical key sizes => 128, 160, 192, 224, 256
    // for (int i=0; i< 24; i++)        {
            for (int j=0; j< 8; j++)
            {
                _Tm[i*8 + j] = Cm;
                Cm = (Cm + Mm);    // mod 2^32;

                _Tr[i*8 + j] = Cr;
                Cr = (Cr + Mr) & 0x1f;            // mod 32
            }
        }
    let tmpKey: Array<Int8> = Array<Int8>(64)
    let length: Int64 = key.size
    Array::copyOf(key,  length)
    // now create ABCDEFGH
    ABCDEFGH        for (int i=0; i< 8; i++)        {
            _workingKey[i] = BytesTo32bits(tmpKey, i*4);
        }
    // Generate the key schedule
    schedule        for (int i=0; i< 12; i++)        {
            // KAPPA <- W2i(KAPPA)
            int i2 = i*2 *8;
            _workingKey[6] ^= F1(_workingKey[7], _Tm[i2  ], _Tr[i2  ]);
            _workingKey[5] ^= F2(_workingKey[6], _Tm[i2+1], _Tr[i2+1]);
            _workingKey[4] ^= F3(_workingKey[5], _Tm[i2+2], _Tr[i2+2]);
            _workingKey[3] ^= F1(_workingKey[4], _Tm[i2+3], _Tr[i2+3]);
            _workingKey[2] ^= F2(_workingKey[3], _Tm[i2+4], _Tr[i2+4]);
            _workingKey[1] ^= F3(_workingKey[2], _Tm[i2+5], _Tr[i2+5]);
            _workingKey[0] ^= F1(_workingKey[1], _Tm[i2+6], _Tr[i2+6]);
            _workingKey[7] ^= F2(_workingKey[0], _Tm[i2+7], _Tr[i2+7]);

            // KAPPA <- W2i+1(KAPPA)
            i2 = (i*2 + 1)*8;
            _workingKey[6] ^= F1(_workingKey[7], _Tm[i2  ], _Tr[i2  ]);
            _workingKey[5] ^= F2(_workingKey[6], _Tm[i2+1], _Tr[i2+1]);
            _workingKey[4] ^= F3(_workingKey[5], _Tm[i2+2], _Tr[i2+2]);
            _workingKey[3] ^= F1(_workingKey[4], _Tm[i2+3], _Tr[i2+3]);
            _workingKey[2] ^= F2(_workingKey[3], _Tm[i2+4], _Tr[i2+4]);
            _workingKey[1] ^= F3(_workingKey[2], _Tm[i2+5], _Tr[i2+5]);
            _workingKey[0] ^= F1(_workingKey[1], _Tm[i2+6], _Tr[i2+6]);
            _workingKey[7] ^= F2(_workingKey[0], _Tm[i2+7], _Tr[i2+7]);

            // Kr_(i) <- KAPPA
            _Kr[i*4    ] = _workingKey[0] & 0x1f;
            _Kr[i*4 + 1] = _workingKey[2] & 0x1f;
            _Kr[i*4 + 2] = _workingKey[4] & 0x1f;
            _Kr[i*4 + 3] = _workingKey[6] & 0x1f;


            // Km_(i) <- KAPPA
            _Km[i*4    ] = _workingKey[7];
            _Km[i*4 + 1] = _workingKey[5];
            _Km[i*4 + 2] = _workingKey[3];
            _Km[i*4 + 3] = _workingKey[1];
        }
    }

    public func encryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64): Int64 {
    int  result[] = new int[4]
    // process the input block
    // batch the units up into 4x32 bit chunks and go for it
    ut block o for it        int A = BytesTo32bits(src, srcIndex)
    let B: Int64 = BytesTo32bits(src, srcIndex + 4)
    let C: Int64 = BytesTo32bits(src, srcIndex + 8)
    let D: Int64 = BytesTo32bits(src, srcIndex + 12)
    CAST_Encipher(A, B, C, D, result)
    // now stuff them into the destination block
    ion block        Bits32ToBytes(result[0], dst, dstIndex)
    Bits32ToBytes(result[1], dst, dstIndex + 4)
    Bits32ToBytes(result[2], dst, dstIndex + 8)
    Bits32ToBytes(result[3], dst, dstIndex + 12)
    return BLOCK_SIZE
    }

    public func decryptBlock(src: Array<Int8>, srcIndex: Int64, dst: Array<Int8>, dstIndex: Int64): Int64 {
    int  result[] = new int[4]
    // process the input block
    // batch the units up into 4x32 bit chunks and go for it
    put blocko for it        int A = BytesTo32bits(src, srcIndex)
    let B: Int64 = BytesTo32bits(src, srcIndex + 4)
    let C: Int64 = BytesTo32bits(src, srcIndex + 8)
    let D: Int64 = BytesTo32bits(src, srcIndex + 12)
    CAST_Decipher(A, B, C, D, result)
    // now stuff them into the destination block
    ion block        Bits32ToBytes(result[0], dst, dstIndex)
    Bits32ToBytes(result[1], dst, dstIndex + 4)
    Bits32ToBytes(result[2], dst, dstIndex + 8)
    Bits32ToBytes(result[3], dst, dstIndex + 12)
    return BLOCK_SIZE
    }

    public func CAST_Encipher(A: Int64, B: Int64, C: Int64, D: Int64, result[]: Int64) {
    var x: Int64
    for (i in 0..6) {
        x = i*4
        // BETA <- Qi(BETA)
        <- Qi(BETA)            C ^= F1(D, _Km[x], _Kr[x])
        B ^= F2(C, _Km[x + 1], _Kr[x + 1])
        A ^= F3(B, _Km[x + 2], _Kr[x + 2])
        D ^= F1(A, _Km[x + 3], _Kr[x + 3])
    }
    for (i in 0..12) {
        x = i*4
        // BETA <- QBARi(BETA)
        QBARi(BETA)            D ^= F1(A, _Km[x + 3], _Kr[x + 3])
        A ^= F3(B, _Km[x + 2], _Kr[x + 2])
        B ^= F2(C, _Km[x + 1], _Kr[x + 1])
        C ^= F1(D, _Km[x], _Kr[x])
    }
    result[0] = A
    result[1] = B
    result[2] = C
    result[3] = D
    }

    public func CAST_Decipher(A: Int64, B: Int64, C: Int64, D: Int64, result[]: Int64) {
    var x: Int64
    for (i in 0..6) {
        x = (11-i)*4
        // BETA <- Qi(BETA)
        <- Qi(BETA)            C ^= F1(D, _Km[x], _Kr[x])
        B ^= F2(C, _Km[x + 1], _Kr[x + 1])
        A ^= F3(B, _Km[x + 2], _Kr[x + 2])
        D ^= F1(A, _Km[x + 3], _Kr[x + 3])
    }
    for (i in 0..12) {
        x = (11-i)*4
        // BETA <- QBARi(BETA)
        QBARi(BETA)            D ^= F1(A, _Km[x + 3], _Kr[x + 3])
        A ^= F3(B, _Km[x + 2], _Kr[x + 2])
        B ^= F2(C, _Km[x + 1], _Kr[x + 1])
        C ^= F1(D, _Km[x], _Kr[x])
    }
    result[0] = A
    result[1] = B
    result[2] = C
    result[3] = D
    }

}